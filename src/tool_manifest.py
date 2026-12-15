"""Repo-pinned tool versions and digests (``tools-manifest.json``).

The build tools that execute inside privileged jobs -- the Morphe CLI
and APKEditor -- used to be resolved as the floating selector
``latest`` at fetch time, with no integrity check stronger than
whatever checksum the release itself happened to publish (audit
M-14/M-16/M-17/M-18/M-23).  A re-tagged or replaced upstream asset
would have flowed straight into every build job.

This module is the single reader of the in-repo manifest that pins
each tool to an exact release tag and an exact SHA-256 per asset.
Verification here is fail-closed: a missing manifest, a malformed
entry, a moving selector as a "version", an unpinned asset, a size
mismatch, or a digest mismatch all raise :class:`ToolManifestError`.
Callers must let that propagate (deleting the offending file first)
instead of falling back to an unverified download.

Trust-source limitation (HQ-H-19, LEG-04): the two verification
routes used by the auto-bump are NOT independent trust sources.
Both the expected digest (the GitHub API ``digest`` field) and the
downloaded bytes come from the same upstream release; agreement
proves transport integrity only, not publisher authenticity.  No
third trust source (publisher signature or external checksum)
exists for these tools.  Per the LEG-04 ruling the verified
auto-bump direct push stays as-is; this note documents the
limitation rather than changing that flow.

Allowlist (HQ-H-20): this manifest is an allowlist, not an opt-in
hint.  A tool/CLI/patch source with no pin here must be refused by
callers, never warned-and-accepted.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

MANIFEST_ENV = "TOOLS_MANIFEST_PATH"
DEFAULT_MANIFEST_PATH = Path(__file__).resolve().parent.parent / "tools-manifest.json"

# A "version" that names a moving target is not a pin.  Mirrors the
# selector set resolve_build_tools rejects for source_tags.
MOVING_SELECTORS = {"latest", "latest-tag", "main", "master", "head", "develop", "dev", "trunk", ""}

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class ToolManifestError(RuntimeError):
    """The tools manifest is missing/invalid, or a file fails verification."""


@dataclass(frozen=True)
class ToolAsset:
    name: str
    url: str
    sha256: str
    size: int | None = None


@dataclass(frozen=True)
class ToolPin:
    name: str
    user: str
    repo: str
    version: str
    assets: dict[str, ToolAsset] = field(default_factory=dict)

    def matches_repo(self, user: str, repo: str) -> bool:
        return (
            self.user.casefold() == str(user).casefold()
            and self.repo.casefold() == str(repo).casefold()
        )


def manifest_path() -> Path:
    override = os.environ.get(MANIFEST_ENV, "").strip()
    return Path(override) if override else DEFAULT_MANIFEST_PATH


def load_manifest(path: Path | None = None) -> dict[str, ToolPin]:
    """Load and fully validate the manifest; raise on any defect."""
    location = path or manifest_path()
    try:
        raw = location.read_text(encoding="utf-8")
    except OSError as error:
        raise ToolManifestError(f"tools manifest is unreadable: {location}: {error}") from error
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as error:
        raise ToolManifestError(f"tools manifest is not valid JSON: {location}: {error}") from error
    if not isinstance(data, dict) or not isinstance(data.get("tools"), dict) or not data["tools"]:
        raise ToolManifestError(f"tools manifest has no 'tools' object: {location}")

    pins: dict[str, ToolPin] = {}
    for name, entry in data["tools"].items():
        if not isinstance(entry, dict):
            raise ToolManifestError(f"tools manifest entry {name!r} is not an object")
        user = str(entry.get("user") or "").strip()
        repo = str(entry.get("repo") or "").strip()
        version = str(entry.get("version") or "").strip()
        if not user or not repo:
            raise ToolManifestError(f"tools manifest entry {name!r} lacks user/repo")
        if version.lower() in MOVING_SELECTORS:
            raise ToolManifestError(
                f"tools manifest entry {name!r} version {version!r} is a moving "
                "selector, not a pinned release tag"
            )
        raw_assets = entry.get("assets")
        if not isinstance(raw_assets, dict) or not raw_assets:
            raise ToolManifestError(f"tools manifest entry {name!r} has no assets")
        assets: dict[str, ToolAsset] = {}
        for asset_name, asset_entry in raw_assets.items():
            if not isinstance(asset_entry, dict):
                raise ToolManifestError(
                    f"tools manifest asset {asset_name!r} of {name!r} is not an object"
                )
            digest = str(asset_entry.get("sha256") or "").strip().lower()
            if not _SHA256_RE.match(digest):
                raise ToolManifestError(
                    f"tools manifest asset {asset_name!r} of {name!r} has no valid "
                    "SHA-256 digest"
                )
            url = str(asset_entry.get("url") or "").strip()
            if not url.startswith("https://"):
                raise ToolManifestError(
                    f"tools manifest asset {asset_name!r} of {name!r} has no https URL"
                )
            size = asset_entry.get("size")
            if size is not None and (not isinstance(size, int) or size <= 0):
                raise ToolManifestError(
                    f"tools manifest asset {asset_name!r} of {name!r} has an invalid size"
                )
            assets[str(asset_name)] = ToolAsset(
                name=str(asset_name), url=url, sha256=digest, size=size
            )
        pins[str(name)] = ToolPin(
            name=str(name), user=user, repo=repo, version=version, assets=assets
        )
    return pins


def get_tool(name: str, path: Path | None = None) -> ToolPin:
    pins = load_manifest(path)
    try:
        return pins[name]
    except KeyError:
        raise ToolManifestError(f"tool {name!r} is not pinned in the tools manifest") from None


def tool_for_repo(user: str, repo: str, path: Path | None = None) -> ToolPin | None:
    """Return the pin covering ``user/repo``, or None if that repo is unpinned."""
    for pin in load_manifest(path).values():
        if pin.matches_repo(user, repo):
            return pin
    return None


def require_tool_for_repo(user: str, repo: str, path: Path | None = None) -> ToolPin:
    """Fail-closed variant of :func:`tool_for_repo` (HQ-H-20 allowlist)."""
    pin = tool_for_repo(user, repo, path)
    if pin is None:
        raise ToolManifestError(
            f"{user}/{repo} is not pinned in tools-manifest.json; "
            "refusing an unpinned tool source (manifest is an allowlist)"
        )
    return pin


def published_sha256(asset: dict) -> str | None:
    """SHA-256 from a release asset's API ``digest`` field, or None."""
    digest = str(asset.get("digest") or "").strip().lower()
    if digest.startswith("sha256:"):
        digest = digest[len("sha256:"):]
    return digest if _SHA256_RE.match(digest) else None


def verify_downloaded_bytes(pin: ToolPin | None, asset: dict, path: Path) -> None:
    """Verify ``path`` against the manifest pin, else the published digest.

    A manifest pin wins.  With no pin, only a strong published
    SHA-256 digest can verify the file; no digest means refusal
    (HQ-H-20: unverified tool/patch downloads are not accepted).
    """
    if pin is not None:
        verify_tool_file(pin, path, asset_name=str(asset.get("name") or path.name))
        return
    digest = published_sha256(asset)
    if digest is None:
        raise ToolManifestError(
            f"{asset.get('name')!r} has no manifest pin and no published "
            "SHA-256 digest; refusing unverified download"
        )
    actual = sha256_file(path)
    if actual != digest:
        path.unlink(missing_ok=True)
        raise ToolManifestError(
            f"SHA-256 mismatch for {asset.get('name')}: published {digest}, "
            f"file has {actual}"
        )


def pinned_versions(path: Path | None = None) -> dict[str, str]:
    """``{tool_name: version}`` -- the frozen tool inputs of a build."""
    return {name: pin.version for name, pin in sorted(load_manifest(path).items())}


def manifest_digest(path: Path | None = None) -> str:
    """Digest of the whole pin set, asset digests included (P-39).

    The tools cache key used to commit only to tool *versions*: a
    same-version asset replacement that only moved the pinned
    digest left the cache key unchanged, so the exact-hit cache
    kept serving the old bytes and the new digest never took
    effect.  Folding every asset's name/URL/digest/size into the
    key makes any pin change bust the cache.
    """
    material = {
        name: {
            "user": pin.user,
            "repo": pin.repo,
            "version": pin.version,
            "assets": {
                asset_name: {
                    "url": asset.url,
                    "sha256": asset.sha256,
                    "size": asset.size,
                }
                for asset_name, asset in sorted(pin.assets.items())
            },
        }
        for name, pin in sorted(load_manifest(path).items())
    }
    encoded = json.dumps(material, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(encoded).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_tool_file(pin: ToolPin, path: Path, asset_name: str | None = None) -> ToolAsset:
    """Fail closed unless ``path`` is exactly the pinned asset's bytes.

    ``asset_name`` defaults to the file's own name.  An asset that is
    not listed in the pin is rejected: silently accepting an unpinned
    executable from a pinned release would reopen the hole the
    manifest exists to close.
    """
    name = asset_name or path.name
    asset = pin.assets.get(name)
    if asset is None:
        raise ToolManifestError(
            f"{name!r} is not pinned in the tools manifest for tool {pin.name!r}; "
            "refusing to use an unpinned executable"
        )
    if not path.is_file():
        raise ToolManifestError(f"pinned tool file does not exist: {path}")
    if asset.size is not None and path.stat().st_size != asset.size:
        raise ToolManifestError(
            f"size mismatch for {name}: manifest pins {asset.size} bytes, "
            f"file has {path.stat().st_size}"
        )
    actual = sha256_file(path)
    if actual != asset.sha256:
        raise ToolManifestError(
            f"SHA-256 mismatch for {name}: manifest pins {asset.sha256}, file has {actual}"
        )
    return asset
