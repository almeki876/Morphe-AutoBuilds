"""Reseam ``patches.json`` release-index parsing (project stage 2).

Owner decision 2026-12-26: anddea Reseam support is an approved
project, with an interim detection exception until 2027-01-31
(see scripts/check_upstream_sources.py).  This module is the
fail-closed, side-effect-free core for resolving a Reseam bundle
from its published index.  It is deliberately NOT wired into any
build or publish path yet: ``PUBLISHING_ENABLED`` stays False
until a YouTube 1-leg target build proves patch application with
a digest-pinned CLI and a trust-verified bundle.  Existing
.mpp/.rvp legs are untouched.

Index shape (verified against anddea v5.0.0, 2026-12-26):
``{"bundle": {"name", "author", "public_key" (64 hex), ...},
"releases": [{"version", "created_at", "download_url",
"prerelease", "patches": [{"id", "name", "compatibility",
"options": [{"key", ...}], ...}]}]}``
"""

from __future__ import annotations

import re
from urllib.parse import urlparse

# Not-publishing gate: flipping this requires the 1-leg proof and
# a separate owner-visible change; nothing imports this module in
# the build path while it is False.
PUBLISHING_ENABLED = False

# Reseam CLI pin candidate, verified 2026-12-26 by downloading
# v1.7.0 reseam-linux-x64 from two independent routes (CDN and
# GitHub mirror); both SHA-256 agreed.  Registration in
# tools-manifest.json happens with the build wiring, not before,
# so no unused tool is fetched by current legs.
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
