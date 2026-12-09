"""Fail fast when repository configuration is internally inconsistent.

This validator deliberately does not access the network.  It is cheap enough
to run at the beginning of every build and before scheduled upstream checks.
"""

from __future__ import annotations

import argparse
import json
import re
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
    "source_policy",
    "excluded_providers",
    "egress_policy",
    "required_apk_entries",
    "merge_split_bundles_with_apkeditor",
    # Consumed by src.providers.require_japanese() (AO-SRC-03): the
    # single-sourced Japanese-resources policy for the identity gate.
    "require_japanese",
}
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
}
PATCH_OPTION_KEYS = {"patch", "key", "value"}
ARCH_ENTRY_KEYS = {"app_name", "source", "arches", "arch"}
SOURCE_ITEM_KEYS = {"name", "user", "repo", "tag", "gitlab"}
# Sources whose upstream repository is disabled.  Their patch entries are
# kept (never dropped without the maintainer's decision) but flagged so
# the dead entries are visible instead of failing mysteriously later.
DEAD_SOURCES = {
    "hoo-dles": "upstream repository hoo-dles/morphe-patches is disabled",
}
# almeki876/Morphe-AutoBuilds is the live operating repository (restored
# 2026-12-09).  The previous home, OkiAir914/Morphe-AutoBuilds, is a
# stopped private backup that returns 404 to the public; it must never
# reappear in user-facing docs or catalogs, where it strands readers.
RETIRED_REPO = "OkiAir914/Morphe-AutoBuilds"
# Normal apps must follow the patch bundle's current default/recommended set.
# These are deliberate exceptions with app-specific patch-selection semantics:
# YouTube/YouTube Music carry user customizations, Gboard combines overlapping
# sources, GitHub explicitly requests its supported Pitch black (AMOLED)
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
    ("yuucho-tsucho", "rushiranpise-universal"),
    ("yuucho-ninsho", "rushiranpise-universal"),
    ("tasker", "heval"),
    ("slack", "slick"),
    ("prime-video-android-tv", "ajstrick81-clone"),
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
    except FileNotFoundError:
        validation.error(f"missing required file: {path.relative_to(ROOT)}")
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


def _validate_state(validation: Validation) -> None:
    data = _load_json(ROOT / "last-tags.json", validation)
    if not isinstance(data, dict):
        validation.error("last-tags.json must be an object")
        return
    for key, value in data.items():
        if not isinstance(value, str):
            validation.error(f"last-tags.json.{key} must be a string")
        elif value.lstrip().startswith(("{", "[")):
            validation.error(
                f"last-tags.json.{key} contains an API response instead of a version"
            )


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


def _validate_docs(validation: Validation) -> None:
    """User-facing docs and catalogs must not link to the retired repo."""
    paths = sorted(ROOT.glob("*.md"))
    import_file = ROOT / "obtainium-apps.json"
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


def validate() -> Validation:
    result = Validation()
    packages = _configured_packages(result)
    patch_pairs = _validate_patch_config(packages, result)
    _validate_arch_config(patch_pairs, result)
    _validate_app_metadata(result)
    _validate_provider_configs(result)
    _validate_sources(result)
    _validate_state(result)
    _validate_workflows(result)
    _validate_docs(result)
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
