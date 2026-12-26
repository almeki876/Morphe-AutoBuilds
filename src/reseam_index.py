"""Reseam ``patches.json`` release-index parsing (project stage 2).

Owner decision 2026-12-26: anddea Reseam support ships as the
normal build path for the two anddea legs (no interim exception,
no silent hold).  This module is the fail-closed core for
resolving a Reseam bundle from its published index: signer pin,
https .reseam only, prereleases never auto-adopted.  The bundle
is applied by the digest-pinned Reseam CLI with ``--trust`` and
the output is re-signed with the repository public keystore, so
existing installs keep updating in place.

Index shape (verified against anddea v5.0.0, 2026-12-26):
``{"bundle": {"name", "author", "public_key" (64 hex), ...},
"releases": [{"version", "created_at", "download_url",
"prerelease", "patches": [{"id", "name", "compatibility",
"options": [{"key", ...}], ...}]}]}``
"""

from __future__ import annotations

import re
from urllib.parse import urlparse

# Publishing is on: the anddea legs build and publish through
# Reseam like every other leg.  A failed proof fails the leg
# loudly; it never silently holds the old bundle.
PUBLISHING_ENABLED = True

# Reseam CLI pin, registered in tools-manifest.json (reseam-cli)
# and verified 2026-12-26 from the GitHub API asset digest plus
# CDN and GitHub mirror downloads; all SHA-256 agreed.
RESEAM_CLI_VERSION = "v1.7.0"
RESEAM_CLI_ASSET = "reseam-linux-x64"
RESEAM_CLI_SHA256 = (
    "b109d62044c0353e147fc077bd82301ee71b24cd2f1d444cdf511940db627995"
)
RESEAM_CLI_SIZE = 25477520

# anddea bundle signer (Ed25519 public key from patches.json
# v5.0.0).  Trust is pinned here, never taken from the index
# alone: an index naming a different signer fails closed.
ANDDEA_BUNDLE_PUBLIC_KEY = (
    "db2e5a51daef4effaae1e8bf487aa7483e56f706f2428f123174f0dea663241e"
)

# Explicit option renames between the recorded v4 config
# (my-patch-config.json) and the v5 Reseam bundle, inventoried
# against patches.json 5.0.0 on 2026-12-26.  Anything not exact
# and not listed here is reported unmapped, never silently dropped.
OPTION_RENAMES = {
    ("Theme", "darkThemeBackgroundColor"): ("Theme", "darkThemeColor"),
    ("Theme", "lightThemeBackgroundColor"): ("Theme", "lightThemeColor"),
    ("Dark theme", "darkThemeBackgroundColor"): ("Theme", "darkThemeColor"),
}


class ReseamIndexError(ValueError):
    """The index does not match the pinned, expected shape."""


def _version_key(version: str) -> tuple:
    match = re.fullmatch(r"v?(\d+(?:\.\d+)*)(?:-(.+))?", str(version or ""))
    if not match:
        raise ReseamIndexError(f"unparseable release version {version!r}")
    core = tuple(int(part) for part in match.group(1).split("."))
    # Stable outranks any prerelease of the same core.
    return (core, match.group(2) is None, match.group(2) or "")


def parse_index(data: object, *, expected_public_key: str) -> dict:
    """Validate an index payload; return it unchanged or raise."""
    if not isinstance(data, dict):
        raise ReseamIndexError("patches.json is not a JSON object")
    bundle = data.get("bundle")
    if not isinstance(bundle, dict):
        raise ReseamIndexError("patches.json has no bundle object")
    public_key = str(bundle.get("public_key") or "")
    if not re.fullmatch(r"[0-9a-f]{64}", public_key):
        raise ReseamIndexError("bundle public_key is not 64 hex chars")
    if public_key != expected_public_key:
        raise ReseamIndexError(
            "bundle signer does not match the pinned public key; "
            "refusing to trust a re-signed index"
        )
    releases = data.get("releases")
    if not isinstance(releases, list) or not releases:
        raise ReseamIndexError("patches.json has no releases")
    for release in releases:
        if not isinstance(release, dict):
            raise ReseamIndexError("release entry is not an object")
        _version_key(str(release.get("version") or ""))
        url = str(release.get("download_url") or "")
        parsed = urlparse(url)
        if parsed.scheme != "https" or not parsed.path.endswith(".reseam"):
            raise ReseamIndexError(
                f"release {release.get('version')!r} download_url is "
                "not an https .reseam asset"
            )
    return data


def latest_stable_release(data: dict) -> dict:
    """Newest non-prerelease release; prereleases never auto-adopt."""
    stable = [
        release for release in data["releases"]
        if not release.get("prerelease")
    ]
    if not stable:
        raise ReseamIndexError("no stable release in patches.json")
    return max(stable, key=lambda r: _version_key(str(r["version"])))


def compatible_versions(release: dict, package: str) -> list[str]:
    """Union of declared compatible versions for one package."""
    versions: list[str] = []
    for patch in release.get("patches") or []:
        compatibility = patch.get("compatibility") or {}
        for entry in compatibility.get("packages") or []:
            if entry.get("package") != package:
                continue
            for version in entry.get("versions") or []:
                if version not in versions:
                    versions.append(version)
    return versions


def _patch_for_package(patches: list[dict], name: str, package: str):
    candidates = [p for p in patches if p.get("name") == name]
    for patch in candidates:
        compatibility = patch.get("compatibility") or {}
        if compatibility.get("kind") == "universal":
            return patch
        if any(
            entry.get("package") == package
            for entry in compatibility.get("packages") or []
        ):
            return patch
    return candidates[0] if len(candidates) == 1 else None


def map_options(options: list[dict], release: dict, package: str) -> dict:
    """Map recorded config options onto the Reseam bundle.

    Returns {"mapped": [...], "unmapped": [...]}; every input
    option appears in exactly one list, so a dropped option is
    always visible (fail-closed reporting, no silent loss).
    """
    patches = release.get("patches") or []
    mapped, unmapped = [], []
    for option in options:
        patch_name, key = option.get("patch"), option.get("key")
        renamed = OPTION_RENAMES.get((patch_name, key))
        target_patch, target_key = renamed or (patch_name, key)
        patch = _patch_for_package(patches, target_patch, package)
        keys = [
            str(opt.get("key") or "")
            for opt in (patch.get("options") or [])
        ] if patch else []
        if patch is not None and target_key in keys:
            mapped.append({
                "patch": target_patch, "key": target_key,
                "value": option.get("value"),
                "renamed_from": (
                    {"patch": patch_name, "key": key} if renamed else None
                ),
            })
        else:
            unmapped.append({"patch": patch_name, "key": key,
                             "value": option.get("value")})
    return {"mapped": mapped, "unmapped": unmapped}


# Recorded-config options that no longer exist upstream, each with
# the evidence-based reason it is safe to exclude.  Anything else
# unmapped fails the build (see map_options callers).
OPTION_EXCLUSIONS = {
    ("Translations for YouTube", "customTranslations"):
        "upstream removed the option; recorded value was empty (no-op)",
    ("Translations for YouTube", "selectedTranslations"):
        "superseded by selectedStringResources, which stays configured",
    ("Translations for YouTube Music", "customTranslations"):
        "upstream removed the option; recorded value was empty (no-op)",
    ("Translations for YouTube Music", "selectedTranslations"):
        "superseded by selectedStringResources, which stays configured",
    ("Dark theme", "materialYou"):
        "upstream removed Material You theming; recorded value was "
        "false, matching the removed feature staying off",
}


def partition_disables(
    names: list[str], release: dict, package: str, bundle_name: str
) -> tuple[list[str], list[str]]:
    """Split configured disables into CLI refs and exclusions.

    Selection runs with ``--preset none``, so a patch is off unless
    explicitly enabled.  A disable naming a patch the bundle no
    longer carries for this package (upstream removal, e.g.
    'Enable compact dialog' for YouTube Music in v5) is therefore
    already satisfied by omission: it is excluded and returned so
    the caller logs it loudly, never silently.  A name resolving
    to more than one patch is ambiguous and fails closed.
    """
    refs: list[str] = []
    excluded: list[str] = []
    for name in names:
        matches = [
            patch for patch in release.get("patches") or []
            if patch.get("name") == name
            and (
                (patch.get("compatibility") or {}).get("kind") == "universal"
                or any(
                    entry.get("package") == package
                    for entry in (
                        (patch.get("compatibility") or {}).get("packages")
                        or []
                    )
                )
            )
        ]
        if len(matches) > 1:
            raise ReseamIndexError(
                f"Reseam disable {name!r} resolves to {len(matches)} "
                f"patches for {package}; refusing to guess"
            )
        if matches:
            refs.append(f"{bundle_name}/{matches[0]['id']}")
        else:
            excluded.append(name)
    return refs, excluded


def to_patches_list(data: dict, release: dict) -> dict:
    """Convert a Reseam index release to patches-list.json shape.

    The rest of the pipeline (dynamic patch selection, compatible
    version resolution, release details) consumes patches-list
    shape; converting once at tool-download time keeps one code
    path instead of a parallel Reseam selection implementation.
    Hidden dependency patches are never selected directly
    (``use`` False); the CLI pulls them in as dependencies.
    """
    patches = []
    for patch in release.get("patches") or []:
        compatibility = patch.get("compatibility") or {}
        compatible: dict[str, list[str]] = {}
        if compatibility.get("kind") == "packages":
            for entry in compatibility.get("packages") or []:
                package = str(entry.get("package") or "")
                versions = [str(v) for v in entry.get("versions") or []]
                if package and versions:
                    compatible[package] = versions
        patches.append({
            "name": patch.get("name"),
            "id": patch.get("id"),
            "description": patch.get("description") or "",
            "use": bool(patch.get("enabled_by_default"))
            and not patch.get("hidden"),
            "hidden": bool(patch.get("hidden")),
            "dependencies": patch.get("dependencies") or [],
            "compatiblePackages": compatible,
            "options": [
                {"key": opt.get("key")}
                for opt in patch.get("options") or []
            ],
        })
    return {"version": str(release.get("version") or ""), "patches": patches}
