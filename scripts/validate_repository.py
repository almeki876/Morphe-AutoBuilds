"""Fail fast when repository configuration is internally inconsistent.

This validator deliberately does not access the network.  It is cheap enough
to run at the beginning of every build and before scheduled upstream checks.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent


ALLOWED_ARCHES = {"universal", "arm64-v8a", "armeabi-v7a"}
KNOWN_PROVIDERS = {
    "github",
    "apkmirror",
    "apkpure",
    "uptodown",
    "softonic",
    "aptoide",
    "apkcombo",
}
SOURCE_POLICIES = {"provider-chain", "google-play-first", "google-play-only"}
EGRESS_POLICIES = {"auto", "japan-first"}
# Keys each configuration layer may carry.  Unknown keys are rejected:
# loaders read with .get() defaults, so a typo'd key otherwise fails
# silently (e.g. a misspelled asset_pattern or egress_policy changes
# routing without any error).
PROVIDER_COMMON_KEYS = {
    "name",
    "package",
    "version",
    "version_code",
    "primary",
    "exclusive",
    "cache",
    "direct_url",
    "arch",
    "fallback_versions",
}
PROVIDER_EXTRA_KEYS = {
    "apkmirror": {"org", "type", "dpi", "release_prefix", "uploads_url"},
    "github": {
        "user",
        "repo",
        "tag",
        "include_prereleases",
        "asset_pattern",
        "asset_exclude",
        "asset_regex",
        "asset_name",
        "version_pattern",
    },
    "aptoide": {"country_fallbacks"},
}
APP_METADATA_KEYS = {
    "package",
    "signing_cert_sha256",
    # F-Droid-route signer pin, separate from the developer pin
    # (src.providers.signing_cert_sha256, PDCA P-06).
    "fdroid_signing_cert_sha256",
    "source_policy",
    "excluded_providers",
    "egress_policy",
    "required_apk_entries",
    "merge_split_bundles_with_apkeditor",
    # Consumed by src.providers.require_japanese() (AO-SRC-03): the
    # single-sourced Japanese-resources policy for the identity gate.
    "require_japanese",
    # Consumed by src.providers.google_play_enabled() (A7-04): whether
    # Google Play may be used for this app (default true).
    "google_play_enabled",
    # Consumed by src.providers.provider_order() (HQ-PORD): optional
    # per-app provider chain override, winning over outcome history.
    "provider_order",
}
# Names a provider_order override may use: every module provider
# plus the Google Play chain position.
# androidapksfree is identity-only (PDCA P-06): it must not be
# declared as a download route in a provider_order override.
PROVIDER_ORDER_NAMES = KNOWN_PROVIDERS | {"google-play", "fdroid"}
PATCH_CONFIG_KEYS = {"_comment", "patch_list"}
PATCH_ENTRY_KEYS = {
    "app_name",
    "source",
    "options",
    "disable",
    "force_enable",
    "required",
    "enabled",
    "skip_build",
    # A skipped leg must record why it cannot build and when to
    # re-check (2026-12-26: paid / oversize legs kept failing every
    # run with no machine-readable reason).
    "skip_reason",
    "review_after",
    # Declared patched-output identity (src.__main__ PatchConfig):
    # bundles whose default patch set renames the package or
    # rewrites versionCode without a configured option.
    "output_package",
    "output_version_code",
    "output_identity_note",
}
# Patch names that rewrite the output identity.  A leg that selects
# one (options / force_enable / required) must declare the resulting
# output_package / output_version_code (or configure the matching
# packageName*/versionCode option), or the patched-output identity
# gate rejects the build only after patching (2026-12-26, 46-leg
# target build 51941383899: five legs failed exactly this way).
# Legs whose declaration lives in code instead of the config
# (Gboard multi-source identities in src/gboard_multi.py, the Prime
# Video clone suffix in _declared_output_identity) are exempt.
OUTPUT_PACKAGE_PATCH_RE = re.compile(
    r"(package rename|change package name|clone |gmscore support|"
    r"microg support)",
    re.IGNORECASE,
)
OUTPUT_VERSION_CODE_PATCH_RE = re.compile(
    r"change version code", re.IGNORECASE
)
OUTPUT_IDENTITY_CODE_DECLARED = {
    ("gboard", "jason"),
    ("gboard", "adobo"),
    ("gboard", "morning-entree"),
    ("gboard", "rambler-enhancements"),
    ("gboard", "gboard-tweaks"),
    ("gboard", "encarnian"),
    ("gboard", "pixelboard"),
    ("gboard", "panta"),
    ("gboard", "gboard-samsung"),
    ("prime-video-android-tv", "ajstrick81-clone"),
}
PATCH_OPTION_KEYS = {"patch", "key", "value"}
ARCH_ENTRY_KEYS = {"app_name", "source", "arches", "arch"}
SOURCE_ITEM_KEYS = {
    "name",
    "user",
    "repo",
    "tag",
    "gitlab",
    "codeberg",
    # Opt a bundle out of pre-release following when its pre-releases
    # target a different package (SwiftKey beta, 2026-12-26).
    "include_prereleases",
}
# Sources whose upstream repository is disabled.  Their patch entries are
# kept (never dropped without the maintainer's decision) but flagged so
# the dead entries are visible instead of failing mysteriously later.
# (hoo-dles was listed here while its GitHub repository was disabled;
# the successor source is registered as hoodles on Codeberg since
# 2026-12-24, so no source is currently dead.)
DEAD_SOURCES: dict[str, str] = {}
# almeki876/Morphe-AutoBuilds is the live operating repository (restored
# 2026-12-09).  The previous home, OkiAir914/Morphe-AutoBuilds, is a
# stopped private backup that returns 404 to the public; it must never
# reappear in user-facing docs or catalogs, where it strands readers.
RETIRED_REPO = "OkiAir914/Morphe-AutoBuilds"
# Normal apps must follow the patch bundle's current default/recommended set.
# These are deliberate exceptions with app-specific patch-selection semantics:
# YouTube/YouTube Music carry user customizations, Gboard combines overlapping
# sources, Mi Fitness combines two sources in one leg, GitHub explicitly requests its supported Pitch black (AMOLED)
# theme from amfakh, Yuucho
# intentionally enables the non-default Hide ADB patch, Tasker enables the
# non-default Remove screenshot restriction patch from Heval, and the Prime
# Video (Android TV) clone build enables Clone Prime Video so it can install
# side-by-side with the non-removable system app.
EXPLICIT_PATCH_SELECTION_EXCEPTIONS = {
    ("youtube", "morphe"),
    ("youtube", "revanced-anddea"),
    ("youtube-music", "morphe"),
    ("youtube-music", "revanced-anddea"),
    ("github", "amfakh"),
    ("gboard", "jason"),
    ("gboard", "adobo"),
    ("gboard", "morning-entree"),
    ("gboard", "rambler-enhancements"),
    ("gboard", "gboard-tweaks"),
    ("gboard", "encarnian"),
    ("gboard", "pixelboard"),
    ("gboard", "panta"),
    ("mi-fitness", "callmebeyonder"),
    ("mi-fitness", "d3vv3"),
    ("yuucho-tsucho", "rushiranpise-universal"),
    ("yuucho-ninsho", "rushiranpise-universal"),
    ("tasker", "heval"),
    ("slack", "slick"),
    ("prime-video-android-tv", "ajstrick81-clone"),
}
# Aggregate patches that already include every feature patch in their
# bundle. Enabling the aggregate together with its constituent patches
# makes the upstream selection guard reject the whole selection
# (Slack/slick v1.5.0, 2026-12-26: all 13 selected patches failed).
# Such a leg must force_enable the aggregate patch alone.
AGGREGATE_ONLY_PATCHES = {
    ("slack", "slick"): "Slick Android",
}
PACKAGE_RE = re.compile(r"^[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)+$")
WORKFLOW_SCRIPT_RE = re.compile(
    r"\bpython(?:3(?:\.\d+)?)?\s+(?:-m\s+)?"
    r"(?P<target>scripts(?:[./][A-Za-z0-9_.-]+)+)"
)
WORKFLOW_DISPATCH_RE = re.compile(
    r"\bgh\s+workflow\s+run\s+(?P<target>[^\s\\]+\.ya?ml)\b"
)


class Validation:
    def __init__(self) -> None:
        self.errors: list[str] = []
        self.warnings: list[str] = []

    def error(self, message: str) -> None:
        self.errors.append(message)

    def warn(self, message: str) -> None:
        self.warnings.append(message)


def _load_json(path: Path, validation: Validation) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as error:
        validation.error(f"missing required file: {path.relative_to(ROOT)} ({error})")
    except (OSError, json.JSONDecodeError) as error:
        validation.error(f"invalid JSON in {path.relative_to(ROOT)}: {error}")
    return None


def _check_unknown_keys(
    data: dict,
    allowed: set[str],
    context: str,
    validation: Validation,
) -> None:
    unknown = sorted(set(data) - allowed)
    if unknown:
        validation.error(f"{context}: unknown key(s): {', '.join(unknown)}")


def _string_list(
    value: Any,
    field: str,
    context: str,
    validation: Validation,
) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list) or any(
        not isinstance(item, str) or not item.strip() for item in value
    ):
        validation.error(f"{context}.{field} must be a list of non-empty strings")
        return []
    if len(value) != len(set(value)):
        validation.error(f"{context}.{field} contains duplicate values")
    return value


def _configured_packages(validation: Validation) -> dict[str, set[str]]:
    result: dict[str, set[str]] = {}

    metadata_root = ROOT / "app-metadata"
    if metadata_root.is_dir():
        for path in sorted(metadata_root.glob("*.json")):
            data = _load_json(path, validation)
            if not isinstance(data, dict):
                validation.error(f"{path.relative_to(ROOT)} must be an object")
                continue
            package = data.get("package")
            if not isinstance(package, str) or not package.strip():
                validation.error(f"{path.relative_to(ROOT)}: missing package ID")
                continue
            result.setdefault(path.stem, set()).add(package)

    apps_root = ROOT / "apps"
    if not apps_root.is_dir():
        validation.error("missing required directory: apps")
        return result
    for provider_dir in sorted(apps_root.iterdir()):
        if not provider_dir.is_dir():
            continue
        if provider_dir.name not in KNOWN_PROVIDERS:
            validation.error(f"unknown provider directory: apps/{provider_dir.name}")
            continue
        for path in sorted(provider_dir.glob("*.json")):
            data = _load_json(path, validation)
            if not isinstance(data, dict):
                validation.error(f"{path.relative_to(ROOT)} must be an object")
                continue
            package = data.get("package")
            if not isinstance(package, str) or not package.strip():
                validation.error(f"{path.relative_to(ROOT)}: missing package ID")
                continue
            result.setdefault(path.stem, set()).add(package)
    for app, packages in sorted(result.items()):
        if len(packages) > 1:
            validation.error(
                f"conflicting package IDs for {app}: {', '.join(sorted(packages))}"
            )
    return result


def _validate_app_metadata(validation: Validation) -> None:
    metadata_root = ROOT / "app-metadata"
    if not metadata_root.is_dir():
        return
    for path in sorted(metadata_root.glob("*.json")):
        data = _load_json(path, validation)
        if not isinstance(data, dict):
            continue
        relative = path.relative_to(ROOT)
        _check_unknown_keys(data, APP_METADATA_KEYS, str(relative), validation)
        if "version_code" in data:
            validation.error(
                f"{relative}: version_code must be resolved from live metadata"
            )
        package = data.get("package")
        if isinstance(package, str) and not PACKAGE_RE.fullmatch(package):
            validation.error(f"{relative}: invalid Android package ID {package!r}")
        policy = data.get("source_policy", "provider-chain")
        if policy not in SOURCE_POLICIES:
            validation.error(
                f"{relative}: source_policy must be one of "
                + ", ".join(sorted(SOURCE_POLICIES))
            )
        egress = data.get("egress_policy", "auto")
        if egress not in EGRESS_POLICIES:
            validation.error(
                f"{relative}: egress_policy must be one of "
                + ", ".join(sorted(EGRESS_POLICIES))
            )
        # A7-04: the Google Play opt-out lives in metadata now; a
        # non-boolean value would silently read as truthy/falsy through
        # bool(), so reject it here instead of at download time.
        if "google_play_enabled" in data and not isinstance(
            data["google_play_enabled"], bool
        ):
            validation.error(f"{relative}: google_play_enabled must be a boolean")
        for provider in _string_list(
            data.get("provider_order"),
            "provider_order",
            str(relative),
            validation,
        ):
            if provider not in PROVIDER_ORDER_NAMES:
                validation.error(
                    f"{relative}: unknown provider_order provider {provider!r}"
                )
        # An excluded provider must not keep a live config file: the file
        # is never read, so it only misleads maintainers into editing a
        # route that cannot run.
        for provider in _string_list(
            data.get("excluded_providers"),
            "excluded_providers",
            str(relative),
            validation,
        ):
            config = ROOT / "apps" / provider / f"{path.stem}.json"
            if config.is_file():
                validation.error(
                    f"{relative}: provider {provider} is excluded but "
                    f"{config.relative_to(ROOT)} still exists"
                )


def _validate_patch_config(
    packages: dict[str, set[str]],
    validation: Validation,
) -> set[tuple[str, str]]:
    data = _load_json(ROOT / "my-patch-config.json", validation)
    if not isinstance(data, dict) or not isinstance(data.get("patch_list"), list):
        validation.error("my-patch-config.json.patch_list must be an array")
        return set()
    _check_unknown_keys(data, PATCH_CONFIG_KEYS, "my-patch-config.json", validation)

    pairs: set[tuple[str, str]] = set()
    for index, entry in enumerate(data["patch_list"]):
        context = f"my-patch-config.json.patch_list[{index}]"
        if not isinstance(entry, dict):
            validation.error(f"{context} must be an object")
            continue
        _check_unknown_keys(entry, PATCH_ENTRY_KEYS, context, validation)
        app = entry.get("app_name")
        source = entry.get("source")
        if not isinstance(app, str) or not app.strip():
            validation.error(f"{context}.app_name must be a non-empty string")
            continue
        if not isinstance(source, str) or not source.strip():
            validation.error(f"{context}.source must be a non-empty string")
            continue
        pair = (app, source)
        if pair in pairs:
            validation.error(f"duplicate patch target: {app} / {source}")
        pairs.add(pair)
        if source in DEAD_SOURCES:
            validation.warn(
                f"{context}: {app} uses dead source {source} "
                f"({DEAD_SOURCES[source]}); entry kept, builds will fail "
                "until the source is restored or replaced"
            )

        if not (ROOT / "sources" / f"{source}.json").is_file():
            validation.error(f"{context}: source config does not exist: {source}")
        if not packages.get(app):
            validation.error(f"{context}: no APK package ID configured for {app}")

        for field in ("enabled", "skip_build"):
            if field in entry and not isinstance(entry[field], bool):
                validation.error(f"{context}.{field} must be a boolean")

        # Leg admission (offline layer): a leg kept out of the build
        # must say why and when to re-check, so blocked legs are a
        # recorded decision instead of a silent repeat failure.  The
        # reason/date fields are meaningless on a building leg.
        skip_reason = entry.get("skip_reason")
        review_after = entry.get("review_after")
        if entry.get("skip_build") is True or entry.get("enabled") is False:
            if not isinstance(skip_reason, str) or not skip_reason.strip():
                validation.error(
                    f"{context}: skipped/disabled leg requires skip_reason"
                )
            if not isinstance(review_after, str) or not re.fullmatch(
                r"\d{4}-\d{2}-\d{2}", review_after or ""
            ):
                validation.error(
                    f"{context}: skipped/disabled leg requires "
                    "review_after (YYYY-MM-DD)"
                )
        elif skip_reason is not None or review_after is not None:
            validation.error(
                f"{context}: skip_reason/review_after require "
                "skip_build or enabled=false"
            )

        output_package = entry.get("output_package")
        if output_package is not None and (
            not isinstance(output_package, str)
            or not PACKAGE_RE.match(output_package)
        ):
            validation.error(
                f"{context}.output_package must be a package name"
            )
        output_version_code = entry.get("output_version_code")
        if output_version_code is not None and (
            not isinstance(output_version_code, int)
            or isinstance(output_version_code, bool)
            or output_version_code <= 0
        ):
            validation.error(
                f"{context}.output_version_code must be a positive integer"
            )
        output_identity_note = entry.get("output_identity_note")
        if output_identity_note is not None and (
            not isinstance(output_identity_note, str)
            or not output_identity_note.strip()
        ):
            validation.error(
                f"{context}.output_identity_note must be a non-empty string"
            )
        if (output_package is not None or output_version_code is not None) and (
            not isinstance(output_identity_note, str)
            or not output_identity_note.strip()
        ):
            validation.error(
                f"{context}: output_package/output_version_code requires "
                "output_identity_note recording why the bundle rewrites "
                "the output identity"
            )

        options = entry.get("options", [])
        if not isinstance(options, list):
            validation.error(f"{context}.options must be an array")
        else:
            option_keys: set[tuple[str, str]] = set()
            for option_index, option in enumerate(options):
                option_context = f"{context}.options[{option_index}]"
                if not isinstance(option, dict):
                    validation.error(f"{option_context} must be an object")
                    continue
                _check_unknown_keys(
                    option, PATCH_OPTION_KEYS, option_context, validation
                )
                missing = {"patch", "key", "value"} - option.keys()
                if missing:
                    validation.error(
                        f"{option_context} is missing: {', '.join(sorted(missing))}"
                    )
                    continue
                patch = option["patch"]
                key = option["key"]
                if not isinstance(patch, str) or not patch.strip():
                    validation.error(f"{option_context}.patch must be non-empty")
                if not isinstance(key, str) or not key.strip():
                    validation.error(f"{option_context}.key must be non-empty")
                option_key = (str(patch), str(key))
                if option_key in option_keys:
                    validation.error(
                        f"{context}: duplicate option {option_key[0]} / {option_key[1]}"
                    )
                option_keys.add(option_key)
        _string_list(entry.get("disable"), "disable", context, validation)
        force_enable = _string_list(
            entry.get("force_enable"), "force_enable", context, validation
        )
        required = _string_list(
            entry.get("required"), "required", context, validation
        )
        if force_enable and pair not in EXPLICIT_PATCH_SELECTION_EXCEPTIONS:
            validation.error(
                f"{context}.force_enable is not allowed for normal apps; "
                "follow the upstream bundle defaults instead"
            )
        if force_enable:
            # A force_enable list activates the CLI's exclusive mode, so a
            # required patch that is not listed can never be applied and the
            # build fails after patching. Catch that mismatch here instead.
            unapplied_required = [
                name for name in required if name not in force_enable
            ]
            if unapplied_required:
                validation.error(
                    f"{context}.required patches are not in force_enable "
                    "and would never be applied (exclusive mode): "
                    + ", ".join(unapplied_required)
                )
        if pair not in OUTPUT_IDENTITY_CODE_DECLARED:
            selected_names = [
                str(option.get("patch", ""))
                for option in (options if isinstance(options, list) else [])
                if isinstance(option, dict)
            ] + force_enable + required
            option_keys_selected = {
                str(option.get("key", ""))
                for option in (options if isinstance(options, list) else [])
                if isinstance(option, dict)
            }
            if any(
                OUTPUT_PACKAGE_PATCH_RE.search(name)
                for name in selected_names
            ) and output_package is None and not any(
                key.startswith("packageName")
                for key in option_keys_selected
            ):
                validation.error(
                    f"{context}: selects a package-rename patch but "
                    "declares no output_package (and no packageName* "
                    "option); the identity gate would reject the "
                    "patched output"
                )
            if any(
                OUTPUT_VERSION_CODE_PATCH_RE.search(name)
                for name in selected_names
            ) and output_version_code is None and (
                "versionCode" not in option_keys_selected
            ):
                validation.error(
                    f"{context}: selects a version-code patch but "
                    "declares no output_version_code (and no "
                    "versionCode option); the identity gate would "
                    "reject the patched output"
                )
        aggregate = AGGREGATE_ONLY_PATCHES.get(pair)
        if aggregate is not None and force_enable != [aggregate]:
            validation.error(
                f"{context}.force_enable must be exactly "
                f"['{aggregate}']: the aggregate patch already includes "
                "its constituent patches, and enabling both makes the "
                "upstream selection guard reject the whole selection"
            )
    return pairs


def _validate_arch_config(
    patch_pairs: set[tuple[str, str]],
    validation: Validation,
) -> None:
    data = _load_json(ROOT / "arch-config.json", validation)
    if not isinstance(data, list):
        validation.error("arch-config.json must be an array")
        return
    seen: set[tuple[str, str]] = set()
    for index, entry in enumerate(data):
        context = f"arch-config.json[{index}]"
        if not isinstance(entry, dict):
            validation.error(f"{context} must be an object")
            continue
        _check_unknown_keys(entry, ARCH_ENTRY_KEYS, context, validation)
        pair = (entry.get("app_name"), entry.get("source"))
        if not all(isinstance(value, str) and value for value in pair):
            validation.error(f"{context} needs non-empty app_name and source")
            continue
        if pair in seen:
            validation.error(f"duplicate architecture target: {pair[0]} / {pair[1]}")
        seen.add(pair)
        if pair not in patch_pairs:
            validation.error(
                f"{context} refers to missing patch target: {pair[0]} / {pair[1]}"
            )
        arches = entry.get("arches", entry.get("arch"))
        if isinstance(arches, str):
            arches = [arches]
        if not isinstance(arches, list) or not arches:
            validation.error(f"{context}.arches must be a non-empty array")
            continue
        unknown = sorted(set(arches) - ALLOWED_ARCHES)
        if unknown:
            validation.error(f"{context} has unsupported arches: {', '.join(unknown)}")


def _validate_provider_configs(validation: Validation) -> None:
    for path in sorted((ROOT / "apps").glob("*/*.json")):
        data = _load_json(path, validation)
        if not isinstance(data, dict):
            continue
        relative = path.relative_to(ROOT)
        allowed = PROVIDER_COMMON_KEYS | PROVIDER_EXTRA_KEYS.get(
            path.parent.name, set()
        )
        _check_unknown_keys(data, allowed, str(relative), validation)
        package = data.get("package")
        if isinstance(package, str) and not PACKAGE_RE.fullmatch(package):
            validation.error(f"{relative}: invalid Android package ID {package!r}")
        version = data.get("version")
        if version is not None and not isinstance(version, str):
            validation.error(f"{relative}: version must be a string")
        if "version_code" in data and not str(version or "").strip():
            # Ported from src/providers.py: a versionCode pin is only
            # meaningful as an exact identity for one pinned versionName
            # (e.g. phone vs TV builds sharing a versionName). A code on
            # its own would silently go stale; unpinned configs resolve
            # the code from live metadata instead.
            validation.error(
                f"{relative}: version_code must accompany an exact "
                "version pin in the same config"
            )
        for flag in ("primary", "exclusive"):
            if flag in data and not isinstance(data[flag], bool):
                validation.error(f"{relative}: {flag} must be a boolean")
        arch = data.get("arch")
        if arch is not None:
            # Compound forms such as "arm64-v8a + armeabi-v7a" are split
            # by the APKMirror variant scorer; validate each part.
            parts = (
                [part.strip() for part in arch.split("+")]
                if isinstance(arch, str)
                else []
            )
            if not parts or any(part not in ALLOWED_ARCHES for part in parts):
                validation.error(
                    f"{relative}: unsupported arch {arch!r}; expected one of "
                    + ", ".join(sorted(ALLOWED_ARCHES))
                )
        fallback_versions = data.get("fallback_versions")
        if fallback_versions is not None:
            if not isinstance(fallback_versions, list) or not fallback_versions:
                validation.error(f"{relative}: fallback_versions must be a non-empty array")
            else:
                for index, fallback in enumerate(fallback_versions):
                    valid_string = isinstance(fallback, str) and bool(fallback.strip())
                    valid_object = (
                        isinstance(fallback, dict)
                        and isinstance(fallback.get("name"), str)
                        and bool(fallback["name"].strip())
                        and (
                            "code" not in fallback
                            or (
                                isinstance(fallback["code"], (str, int))
                                and str(fallback["code"]).isdigit()
                            )
                        )
                    )
                    if not valid_string and not valid_object:
                        validation.error(
                            f"{relative}.fallback_versions[{index}] must contain a version name"
                        )
        if data.get("exclusive") is True and data.get("primary") is not True:
            validation.error(f"{relative}: exclusive requires primary=true")
        if path.parent.name == "github":
            for field in ("user", "repo"):
                if not isinstance(data.get(field), str) or not data[field].strip():
                    validation.error(f"{relative}: missing GitHub field {field}")
            selectors = ("asset_pattern", "asset_regex", "asset_name")
            if not any(data.get(field) for field in selectors):
                validation.warn(
                    f"{relative}: no asset selector; first matching release asset is fragile"
                )


def _safe_artifact_part(value: str) -> str:
    """Mirror src.__main__._safe_artifact_part for collision checks.

    Kept as a local copy on purpose: validate_repository.py must stay
    importable without the build's heavy module graph.
    """
    return re.sub(r"[^A-Za-z0-9._-]+", "-", value).strip("-") or "unknown"


def _validate_deliverable_names(
    patch_pairs: set[tuple[str, str]],
    validation: Validation,
) -> None:
    """A7-07: sanitized deliverable APK names must be unique.

    ``_deliverable_apk_name`` collapses every non-alphanumeric run to
    a single ``-``, so two distinct (app, arch, source) triples can
    sanitize to the same filename (e.g. sources ``foo-bar`` and
    ``foo_bar``) and one run's signed APK would silently overwrite the
    other's.  Check the full triple with a fixed placeholder version:
    the version part varies per release and cannot cause a config
    collision, while the app/arch/source parts are config.
    """
    data = _load_json(ROOT / "arch-config.json", validation)
    arches_by_pair: dict[tuple[str, str], list[str]] = {}
    if isinstance(data, list):
        for entry in data:
            if not isinstance(entry, dict):
                continue
            pair = (entry.get("app_name"), entry.get("source"))
            if not all(isinstance(value, str) and value for value in pair):
                continue
            arches = entry.get("arches", entry.get("arch"))
            if isinstance(arches, str):
                arches = [arches]
            if isinstance(arches, list) and arches:
                arches_by_pair[pair] = [str(arch) for arch in arches]
    seen: dict[str, tuple[str, str, str]] = {}
    for app, source in sorted(patch_pairs):
        for arch in arches_by_pair.get((app, source), ["universal"]):
            name = (
                f"{_safe_artifact_part(app)}-{_safe_artifact_part(arch)}-"
                f"{_safe_artifact_part(source)}-v0.apk"
            )
            previous = seen.get(name)
            if previous is not None:
                validation.error(
                    "deliverable APK name collision after sanitization: "
                    f"{previous[0]}/{previous[1]}/{previous[2]} and "
                    f"{app}/{source}/{arch} both produce {name!r}"
                )
            else:
                seen[name] = (app, source, arch)


def _validate_sources(validation: Validation) -> None:
    for path in sorted((ROOT / "sources").glob("*.json")):
        data = _load_json(path, validation)
        if not isinstance(data, list) or not data:
            validation.error(f"{path.relative_to(ROOT)} must be a non-empty array")
            continue
        for index, item in enumerate(data):
            if not isinstance(item, dict):
                validation.error(
                    f"{path.relative_to(ROOT)}[{index}] must be an object"
                )
                continue
            context = f"{path.relative_to(ROOT)}[{index}]"
            _check_unknown_keys(item, SOURCE_ITEM_KEYS, context, validation)
            if index == 0:
                if not isinstance(item.get("name"), str) or not item["name"].strip():
                    validation.error(f"{context}: source header needs a name")
                continue
            for field in ("user", "repo", "tag"):
                if not isinstance(item.get(field), str) or not item[field].strip():
                    validation.error(f"{context}: missing release field {field}")
            # Host flags select the release API; a truthy non-bool or
            # both flags at once would silently pick one host and
            # resolve the source against the wrong upstream.
            for flag in ("gitlab", "codeberg", "include_prereleases"):
                if flag in item and not isinstance(item[flag], bool):
                    validation.error(f"{context}: {flag} must be a boolean")
            if item.get("gitlab") and item.get("codeberg"):
                validation.error(
                    f"{context}: gitlab and codeberg are mutually exclusive"
                )


def _known_state_keys() -> set[str] | None:
    """State keys the current configuration can still produce.

    ``None`` when the configuration cannot be read (other checks
    already report that); the unknown-key check is then skipped
    rather than guessing.
    """
    try:
        config = json.loads(
            (ROOT / "my-patch-config.json").read_text(encoding="utf-8")
        )
        entries = config["patch_list"]
        apps = {str(entry["app_name"]) for entry in entries}
        sources = {str(entry["source"]) for entry in entries}
    except (OSError, ValueError, KeyError, TypeError):
        return None
    sources_dir = ROOT / "sources"
    if sources_dir.is_dir():
        sources |= {path.stem for path in sources_dir.glob("*.json")}
    return (
        sources
        | {f"apk_{app}" for app in apps}
        | {"morphe_cli", "morphe_toolchain_digests"}
    )


def _validate_state(validation: Validation) -> None:
    data = _load_json(ROOT / "last-tags.json", validation)
    if not isinstance(data, dict):
        validation.error("last-tags.json must be an object")
        return
    for key, value in data.items():
        # HQ-L-14: morphe_toolchain_digests is a nested dict by design (writer schema).
        if key == "morphe_toolchain_digests":
            if not isinstance(value, dict) or not all(isinstance(v, str) for v in value.values()):
                validation.error("last-tags.json.morphe_toolchain_digests must be an object of strings")
            continue
        if not isinstance(value, str):
            validation.error(f"last-tags.json.{key} must be a string")
        elif value.lstrip().startswith(("{", "[")):
            validation.error(
                f"last-tags.json.{key} contains an API response instead of a version"
            )
    # PDCA P-92: dead entries (removed sources/apps) used to sit in
    # the state file forever because nothing compared its keys
    # against the configuration.  An unknown key is an error so a
    # removal cleans its anchor up in the same change.
    known = _known_state_keys()
    if known is not None:
        for key in sorted(set(data) - known):
            validation.error(
                f"last-tags.json.{key} is not a configured source, "
                "app anchor, or toolchain key; remove the dead entry"
            )
    # The recorded digests must belong to the recorded toolchain
    # pair; a mismatch means the fallback would verify a download
    # against another pair's hashes.
    digests = data.get("morphe_toolchain_digests")
    if isinstance(digests, dict):
        if (
            digests.get("cli_tag") != data.get("morphe_cli")
            or digests.get("patch_tag") != data.get("morphe")
        ):
            validation.error(
                "last-tags.json.morphe_toolchain_digests does not "
                "match the recorded morphe_cli/morphe pair"
            )
    # PDCA P-76: bare-name apk anchors cannot see a code-only
    # hotfix.  They migrate on the app's next successful build (or
    # via seed_version_codes evidence); keep the remaining set
    # visible as one warning instead of letting it be forgotten.
    bare = sorted(
        key[len("apk_"):]
        for key, value in data.items()
        if key.startswith("apk_")
        and isinstance(value, str)
        and not re.match(r"^\d+ \(", value.strip())
    )
    if bare:
        validation.warn(
            f"last-tags.json has {len(bare)} bare-name apk anchor(s) "
            "without a versionCode (code-only hotfixes are invisible "
            "until their next build): " + ", ".join(bare)
        )
    _validate_virustotal_exclusions(validation)

def _validate_virustotal_exclusions(validation: Validation) -> None:
    """HQ-H-18: committed exclusions file must be the intended JSON schema; fail loud."""
    path = ROOT / "virustotal_exclusions.json"
    if not path.is_file(): return
    try: data = json.loads(path.read_text(encoding="utf-8"))
    except Exception as e:
        validation.error(f"virustotal_exclusions.json is not valid JSON ({e}); expected the exclusions schema"); return
    if not isinstance(data, dict) or not isinstance(data.get("exclusions"), list) or "version" not in data:
        validation.error("virustotal_exclusions.json must be an object with version and exclusions[]"); return
    for i, item in enumerate(data["exclusions"]):
        if not isinstance(item, dict) or not all(isinstance(item.get(k), list) for k in ("sha256",)):
            validation.error(f"virustotal_exclusions.json.exclusions[{i}] is malformed")


def _workflow_script_path(target: str) -> Path:
    if "/" in target:
        path = Path(target)
    else:
        path = Path(*target.split("."))
    return path if path.suffix == ".py" else path.with_suffix(".py")


def _validate_workflows(validation: Validation) -> None:
    """Reject workflow commands whose repository-local targets are missing."""
    workflow_root = ROOT / ".github" / "workflows"
    if not workflow_root.is_dir():
        validation.error("missing required directory: .github/workflows")
        return

    workflows = sorted((*workflow_root.glob("*.yml"), *workflow_root.glob("*.yaml")))
    if not workflows:
        validation.error(".github/workflows contains no workflow files")
        return

    for workflow in workflows:
        try:
            text = workflow.read_text(encoding="utf-8")
        except OSError as error:
            validation.error(f"cannot read {workflow.relative_to(ROOT)}: {error}")
            continue
        relative = workflow.relative_to(ROOT)
        for match in WORKFLOW_SCRIPT_RE.finditer(text):
            script = _workflow_script_path(match.group("target"))
            if not (ROOT / script).is_file():
                validation.error(f"{relative}: missing referenced script {script}")
        for match in WORKFLOW_DISPATCH_RE.finditer(text):
            target = match.group("target").strip("'\"")
            if not (workflow_root / target).is_file():
                validation.error(f"{relative}: missing dispatched workflow {target}")


# A job that never installs project dependencies runs its scripts with
# the bare runner Python.  Any script it runs must therefore import
# with the standard library only: a top-level ``from src import ...``
# dies at import time because src/__init__.py pulls in curl_cffi /
# PyGithub (R9-B-01 — archive_job_logs.py failed exactly this way in
# the upload-build-outputs job, and persist_provider_health.py had
# the same defect).  This check probes every such script with a bare
# interpreter (``python -S`` blocks site-packages, so no installed
# project dependency can leak in) and fails the build if one stops
# importing bare.
_NO_DEPS_SCRIPT_RE = re.compile(
    r"\bpython3\s+(?:-m\s+)?"
    r"(?P<target>(?:\.pristine/)?(?:scripts|src|\.github/scripts)(?:[./][A-Za-z0-9_.-]+)+)"
)
_JOB_HEADER_RE = re.compile(r"^  ([A-Za-z0-9][A-Za-z0-9_-]*):\s*(?:#.*)?$", re.M)
_NODEPS_PROBE_CODE = (
    "import importlib.util, sys\n"
    "from pathlib import Path\n"
    "path = Path(sys.argv[1]).resolve()\n"
    "sys.path.insert(0, sys.argv[2])\n"
    "spec = importlib.util.spec_from_file_location('_morphe_nodeps_probe', path)\n"
    "module = importlib.util.module_from_spec(spec)\n"
    "sys.modules[spec.name] = module\n"
    "spec.loader.exec_module(module)\n"
)


def _no_deps_jobs(text: str) -> dict[str, str]:
    """Job name -> body for the jobs in one workflow file."""
    jobs: dict[str, str] = {}
    jobs_at = text.find("\njobs:")
    if jobs_at < 0:
        return jobs
    headers = list(_JOB_HEADER_RE.finditer(text))
    for index, header in enumerate(headers):
        if header.start() < jobs_at:
            continue
        end = (
            headers[index + 1].start()
            if index + 1 < len(headers)
            else len(text)
        )
        jobs[header.group(1)] = text[header.start():end]
    return jobs


def _probe_no_deps_import(script: Path) -> str | None:
    """None when the script imports bare; else the failure's last line.

    The probe runs with the repo root as cwd and GITHUB_OUTPUT
    pointed at a scratch file: a few legacy scripts do their work at
    import time (prepare_matrix.py reads my-patch-config.json and
    writes the matrix to GITHUB_OUTPUT on import), so a bare temp
    directory would fail them for reasons unrelated to imports.  The
    question this probe answers is narrowly "does the import itself
    succeed without project dependencies" — so only import errors
    count as failures; any other exception is the script's runtime
    behavior, not an import-dependency defect.
    """
    with tempfile.TemporaryDirectory(prefix="morphe-nodeps-probe-") as directory:
        output_file = Path(directory) / "github-output"
        output_file.touch()
        env = dict(os.environ)
        env["GITHUB_OUTPUT"] = str(output_file)
        try:
            result = subprocess.run(
                [
                    sys.executable,
                    "-S",
                    "-c",
                    _NODEPS_PROBE_CODE,
                    str(script),
                    str(ROOT),
                ],
                cwd=str(ROOT),
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
            )
        except subprocess.TimeoutExpired:
            return "import timed out after 30s"
        if result.returncode == 0:
            return None
        tail = (result.stderr or "").strip().splitlines()
        last = tail[-1] if tail else f"exit {result.returncode}"
        if "ModuleNotFoundError" in last or "ImportError" in last:
            return last
        return None


def _validate_no_deps_scripts(validation: Validation) -> None:
    """Every script a no-deps job runs must import under bare Python."""
    workflow_root = ROOT / ".github" / "workflows"
    if not workflow_root.is_dir():
        return
    workflows = sorted((*workflow_root.glob("*.yml"), *workflow_root.glob("*.yaml")))
    probed: dict[str, str | None] = {}
    for workflow in workflows:
        try:
            text = workflow.read_text(encoding="utf-8")
        except OSError:
            continue  # _validate_workflows already reports unreadable files
        relative = workflow.relative_to(ROOT)
        for job_name, body in _no_deps_jobs(text).items():
            # A job installs dependencies when any setup step says so
            # (the action defaults to 'true' when the key is absent)
            # or when a step runs `pip install` itself (check-upstream
            # installs mid-job, so its later scripts are covered).
            if re.search(
                r"install-dependencies:\s*['\"]?true['\"]?", body
            ) or "pip install" in body:
                continue
            has_false_setup = bool(
                re.search(
                    r"install-dependencies:\s*['\"]?false['\"]?", body
                )
            )
            if "setup-python-project" in body and not has_false_setup:
                continue  # default-'true' setup installs dependencies
            for match in _NO_DEPS_SCRIPT_RE.finditer(body):
                target = match.group("target").removeprefix(".pristine/")
                script = _workflow_script_path(target)
                if not (ROOT / script).is_file():
                    continue  # _validate_workflows reports the missing file
                key = str(script)
                if key not in probed:
                    probed[key] = _probe_no_deps_import(ROOT / script)
                error = probed[key]
                if error is not None:
                    validation.error(
                        f"{relative}: no-deps job {job_name} runs {script}, "
                        "which does not import under a bare stdlib-only "
                        f"Python: {error}"
                    )


def _validate_docs(validation: Validation) -> None:
    """User-facing docs and catalogs must not link to the retired repo."""
    paths = sorted(ROOT.glob("*.md"))
    for name in ("obtainium-apps.json", "obtainium-migrations.json"):
        import_file = ROOT / name
        if import_file.is_file():
            paths.append(import_file)
    obtainium_dir = ROOT / "obtainium"
    if obtainium_dir.is_dir():
        paths.extend(sorted(obtainium_dir.glob("*.json")))
    for path in paths:
        try:
            text = path.read_text(encoding="utf-8")
        except OSError as error:
            validation.error(f"cannot read {path.relative_to(ROOT)}: {error}")
            continue
        if RETIRED_REPO in text:
            validation.error(
                f"{path.relative_to(ROOT)}: links to retired repository "
                f"{RETIRED_REPO}"
            )


def _validate_obtainium_migrations(validation: Validation) -> None:
    """The persisted migration records must stay machine-readable.

    A corrupt obtainium-migrations.json otherwise surfaces only as a
    generator crash in a later workflow; validation names it here,
    in the same problem format as every other repository defect.
    """
    path = ROOT / "obtainium-migrations.json"
    if not path.is_file():
        validation.error("obtainium-migrations.json is missing")
        return
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
        records = document["migrations"]
        if (
            document.get("schemaVersion") != 1
            or isinstance(document.get("schemaVersion"), bool)
            or not isinstance(records, list)
        ):
            raise ValueError("expected schemaVersion 1 with a migrations list")
        config = json.loads((ROOT / "my-patch-config.json").read_text(encoding="utf-8"))
        current = {
            (str(item.get("app_name", "")).casefold(), str(item.get("source", "")).casefold())
            for item in config.get("patch_list", [])
            if isinstance(item, dict)
        }
        seen: set[tuple[str, str]] = set()
        for record in records:
            for key in ("app", "oldSource", "oldFilter", "replacements"):
                if key not in record:
                    raise ValueError(f"migration record lacks {key}: {record!r}")
            for key in ("app", "oldSource", "oldFilter"):
                if not isinstance(record[key], str) or not record[key].strip():
                    raise ValueError(f"migration {key} is empty: {record!r}")
            identity = (record["app"].casefold(), record["oldSource"].casefold())
            if identity in seen:
                raise ValueError(f"duplicate migration record: {identity}")
            if identity in current:
                raise ValueError(f"current pair recorded as migration: {identity}")
            seen.add(identity)
            if not isinstance(record["replacements"], list):
                raise ValueError(f"replacements is not a list: {record!r}")
            for replacement in record["replacements"]:
                if not isinstance(replacement, dict):
                    raise ValueError(f"replacement is not an object: {replacement!r}")
                for key in ("source", "name", "filter"):
                    if key not in replacement:
                        raise ValueError(f"replacement lacks {key}: {replacement!r}")
                    if not isinstance(replacement[key], str) or not replacement[key].strip():
                        raise ValueError(
                            f"replacement {key} is empty: {replacement!r}"
                        )
    except (OSError, ValueError, KeyError, TypeError) as error:
        validation.error(f"obtainium-migrations.json is invalid: {error}")


def validate() -> Validation:
    result = Validation()
    packages = _configured_packages(result)
    patch_pairs = _validate_patch_config(packages, result)
    _validate_arch_config(patch_pairs, result)
    _validate_deliverable_names(patch_pairs, result)
    _validate_app_metadata(result)
    _validate_provider_configs(result)
    _validate_sources(result)
    _validate_state(result)
    _validate_workflows(result)
    _validate_no_deps_scripts(result)
    _validate_docs(result)
    _validate_obtainium_migrations(result)
    return result


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--json", action="store_true", help="emit machine-readable output")
    args = parser.parse_args()
    result = validate()
    if args.json:
        print(
            json.dumps(
                {"errors": result.errors, "warnings": result.warnings},
                ensure_ascii=False,
                indent=2,
            )
        )
    else:
        for warning in result.warnings:
            print(f"WARNING: {warning}")
        for error in result.errors:
            print(f"ERROR: {error}")
        print(
            f"Repository validation: {len(result.errors)} error(s), "
            f"{len(result.warnings)} warning(s)"
        )
    return 1 if result.errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
