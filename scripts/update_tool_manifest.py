"""Auto-track upstream tool releases into ``tools-manifest.json``.

Owner decision (2026-12-09): the tool pins stay, but they follow
upstream.  For each pinned tool this script asks GitHub for the
latest stable release; when that is newer than the pin, every pinned
asset's digest must be proven by TWO independent routes before the
pin moves:

1. the digest GitHub's API reports for the release asset, and
2. a digest measured locally after downloading the asset.

Only if both routes agree for every asset of the tool is the pin
rewritten (tag, URL, SHA-256, size).  Any disagreement, missing API
digest, unreachable route, or an asset that cannot be found in the
new release (e.g. renamed beyond the version substitution) aborts
the whole run: the manifest is left untouched and the exit code is
non-zero, with a per-tool ledger explaining each verdict.

GitLab-hosted pins (the paresh-patches source) auto-track through
the GitLab Releases API, and Codeberg-hosted pins through the
Codeberg Releases API.  Neither publishes asset digests, and
two downloads from the same host prove nothing against an upstream
compromise (owner decision 2026-12-17: keep only verification that
has real effect), so a new version is adopted on first sight with
its digest and size recorded in the pin, and every later run
re-downloads the pinned asset once and fails loudly if the same
version's bytes changed.  A pin hosted anywhere else cannot be
verified by either route and is a verification failure, never
reported as current.

Bumps are applied per tool (P-20): one tool failing verification
no longer blocks every other tool's verified bump.

Exit codes: 0 = every pin already current, nothing changed;
3 = at least one pin was bumped, none failed, manifest rewritten;
4 = partial: at least one pin was bumped AND at least one failed
verification; the verified bumps were written, the failed pins
were left untouched;
1 = verification failed and nothing was bumped, manifest untouched;
2 = infrastructure error (manifest unreadable/invalid, rewritten
manifest failed re-validation, or another error outside per-tool
verification), nothing changed.  HQ-L-39: 1 and 2 must differ so a
workflow can tell "upstream did not verify" from "our own setup is
broken".  Workflow mapping (operations.yml): 0/3 = success paths;
4 = commit the partial bump AND open/update the rejection issue;
1 = open/update the rejection issue; 2 = fail the job loudly as an
infrastructure error (do NOT file it as a verification rejection).
"""

from __future__ import annotations

import json
import os
import re
import sys
import tempfile
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
if str(REPOSITORY_ROOT) not in sys.path:
    sys.path.insert(0, str(REPOSITORY_ROOT))

from src import tool_manifest
from src.tool_manifest import ToolPin
from src.versioning import version_name_order_key

EXIT_CURRENT = 0
EXIT_BUMPED = 3
EXIT_PARTIAL = 4
EXIT_FAILED = 1
EXIT_INFRASTRUCTURE = 2

FetchJson = Callable[[str], Any]
Download = Callable[[str], tuple[str, int]]

# Download guard rails (C-04): verification downloads only ever come
# from the release hosts the pins themselves use, and no pinned
# tool asset is anywhere near this size (the largest is ~50 MB).
_DOWNLOAD_HOSTS = {"github.com", "gitlab.com", "codeberg.org"}
_MAX_DOWNLOAD_BYTES = 512 * 1024 * 1024


class UpdateError(RuntimeError):
    """One tool's update could not be verified."""


def _version_key(tag: str) -> tuple:
    """Order a release tag: core, prerelease rank, prerelease number.

    The old key was every digit run in the tag, so ``v1.21.0-dev.1``
    keyed ``(1, 21, 0, 1)`` above the ``v1.21.0`` stable ``(1, 21,
    0)``: once a pin followed a dev release it could never advance
    to the same-core stable (2026-12-25).  Sharing
    :func:`src.versioning.version_name_order_key` keeps the pin
    order identical to check-upstream's release order: a same-core
    stable advances a dev pin, and a next-core dev still ranks above
    the current stable.
    """
    return version_name_order_key(tag) or ((0,), 0, 0)


def _is_patch_asset_name(name: object) -> bool:
    """Match the patch bundle formats check-upstream accepts."""
    normalized = str(name or "").casefold()
    return normalized.endswith((".mpp", ".rvp", ".reseam")) or (
        normalized.endswith(".jar") and "patch" in normalized
    )


def _release_order_key(tag: object, published_at: object) -> tuple:
    """Candidate order shared with check-upstream (P-37).

    Plain version tags rank above channel-prefixed tags, version
    order decides next, and publication time only breaks ties -- so
    an old-line hotfix published later cannot hide a newer release,
    and a channel line cannot outrank the plain line.
    """
    text = str(tag or "")
    plain = re.match(r"v?\d", text, re.IGNORECASE) is not None
    key = version_name_order_key(text)
    return (plain, key is not None, key or ((0,), 0, 0), str(published_at or ""))


def _candidate_asset_names(asset_name: str, old_tag: str, new_tag: str) -> list[str]:
    """Names the pinned asset may carry in the new release.

    Only the version substitution is predictable (``...-1.4.9.jar``
    under tag ``V1.4.9`` becomes ``...-1.5.0.jar`` under ``V1.5.0``);
    any other rename must stop the bump for human review.
    """
    candidates = {asset_name.replace(old_tag, new_tag)}
    old_core = old_tag.lstrip("vV")
    new_core = new_tag.lstrip("vV")
    if old_core and old_core != old_tag or new_core != new_tag:
        candidates.add(asset_name.replace(old_core, new_core))
    return sorted(candidates)


@dataclass
class ToolOutcome:
    name: str
    status: str  # "current" | "bumped" | "failed"
    ledger: list[str] = field(default_factory=list)
    new_entry: dict[str, Any] | None = None


def _fetch_json(url: str) -> Any:
    host = urllib.parse.urlparse(url).hostname or ""
    headers = {
        "Accept": "application/json",
        "User-Agent": "Morphe-AutoBuilds-tool-manifest",
    }
    # The GitHub token must never travel to another host (GitLab
    # included): it is attached only for api.github.com.
    if host == "api.github.com":
        headers["Accept"] = "application/vnd.github+json"
        token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
        if token:
            headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(request, timeout=60) as response:
        return json.load(response)


def _download(url: str) -> tuple[str, int]:
    """Download one asset to a temp file; return (sha256, size)."""
    parts = urllib.parse.urlparse(url)
    if parts.scheme != "https" or (parts.hostname or "") not in _DOWNLOAD_HOSTS:
        raise UpdateError(f"refusing verification download from {url!r}")
    with tempfile.TemporaryDirectory(prefix="morphe-tool-") as tmp:
        target = Path(tmp) / "asset"
        request = urllib.request.Request(
            url, headers={"User-Agent": "Morphe-AutoBuilds-tool-manifest"}
        )
        size = 0
        with urllib.request.urlopen(request, timeout=300) as response, target.open("wb") as out:
            while chunk := response.read(1024 * 1024):
                size += len(chunk)
                if size > _MAX_DOWNLOAD_BYTES:
                    raise UpdateError(
                        f"verification download from {url!r} exceeds "
                        f"{_MAX_DOWNLOAD_BYTES} bytes; refusing"
                    )
                out.write(chunk)
        return tool_manifest.sha256_file(target), target.stat().st_size


def _evaluate_gitlab_tool(
    pin: ToolPin, fetch_json: FetchJson, download: Download
) -> ToolOutcome:
    """Auto-track a GitLab-hosted pin (paresh-patches).

    First-sight recording plus same-version change detection (owner
    decision 2026-12-17): a newer release is downloaded once and
    its digest/size become the pin; while the pin is current, the
    pinned asset is re-downloaded once per run and any digest/size
    change under the same version fails verification (the workflow
    then opens/updates the rejection issue and the pin does not
    move, so builds keep refusing the changed bytes).
    """
    outcome = ToolOutcome(name=pin.name, status="current")
    project = urllib.parse.quote(f"{pin.user}/{pin.repo}", safe="")
    api = f"https://gitlab.com/api/v4/projects/{project}/releases?per_page=100"
    try:
        releases = fetch_json(api)
    except Exception as error:  # noqa: BLE001 - ledger, then abort
        outcome.status = "failed"
        outcome.ledger.append(f"{pin.name}: GitLab releases query failed: {error}")
        return outcome
    if not isinstance(releases, list):
        outcome.status = "failed"
        outcome.ledger.append(
            f"{pin.name}: GitLab API returned a non-list payload for {api}"
        )
        return outcome
    # Same candidate selection as check-upstream: only releases
    # carrying a patch bundle, never an upcoming release, plain
    # tags above channel tags, version order before publication
    # time.  Taking the newest by publication time alone let an
    # old-line hotfix (or a channel line) hide the newest release.
    published = [
        release
        for release in releases
        if isinstance(release, dict)
        and release.get("released_at")
        and not release.get("upcoming_release")
        and isinstance(release.get("assets"), dict)
        and any(
            _is_patch_asset_name(link.get("name"))
            for link in release["assets"].get("links") or []
            if isinstance(link, dict)
        )
    ]
    published.sort(
        key=lambda release: _release_order_key(
            release.get("tag_name"), release.get("released_at")
        ),
        reverse=True,
    )
    if not published:
        outcome.status = "failed"
        outcome.ledger.append(
            f"{pin.name}: GitLab project has no published release "
            "with a patch bundle"
        )
        return outcome
    release = published[0]
    latest_tag = str(release.get("tag_name") or "").strip()
    if not latest_tag:
        outcome.status = "failed"
        outcome.ledger.append(f"{pin.name}: latest GitLab release has no tag_name")
        return outcome
    if _version_key(latest_tag) <= _version_key(pin.version):
        # Same-version change detection: one download per pinned
        # asset, compared with the recorded digest/size.
        for asset_name, recorded in pin.assets.items():
            url = str(recorded.url or "")
            parts = urllib.parse.urlparse(url)
            if parts.scheme != "https" or parts.hostname != "gitlab.com":
                outcome.status = "failed"
                outcome.ledger.append(
                    f"{pin.name}: pinned asset {asset_name!r} has no "
                    "gitlab.com URL to re-check"
                )
                return outcome
            try:
                digest, size = download(url)
            except Exception as error:  # noqa: BLE001 - ledger, then abort
                outcome.status = "failed"
                outcome.ledger.append(
                    f"{pin.name}: re-check download of {asset_name} "
                    f"failed: {error}"
                )
                return outcome
            if digest != recorded.sha256 or (
                recorded.size is not None and size != recorded.size
            ):
                outcome.status = "failed"
                outcome.ledger.append(
                    f"{pin.name}: pinned asset {asset_name} changed "
                    f"under the same version {pin.version}: recorded "
                    f"sha256 {recorded.sha256} "
                    f"({recorded.size} bytes), now {digest} "
                    f"({size} bytes); pin left unchanged"
                )
                return outcome
        outcome.ledger.append(
            f"{pin.name}: pin {pin.version} is current (latest: "
            f"{latest_tag}); pinned bytes unchanged"
        )
        return outcome

    assets = release.get("assets") if isinstance(release.get("assets"), dict) else {}
    links = {
        str(link.get("name") or ""): link
        for link in assets.get("links") or []
        if isinstance(link, dict)
    }
    new_assets: dict[str, Any] = {}
    for asset_name in pin.assets:
        candidates = _candidate_asset_names(asset_name, pin.version, latest_tag)
        found = [name for name in candidates if name in links]
        if len(found) != 1:
            outcome.status = "failed"
            outcome.ledger.append(
                f"{pin.name}: asset {asset_name!r} not found under an "
                f"expected name in {latest_tag} (looked for "
                f"{candidates}); a rename beyond the version "
                "substitution needs human review"
            )
            return outcome
        name = found[0]
        link = links[name]
        # Use the asset link the API reports, never a constructed
        # /-/releases/<tag>/downloads/<name> URL: that shape only
        # exists for release-upload assets (paresh); generic-package
        # assets (gin-patches) live under /api/v4/projects/.../
        # packages/generic/... and the constructed URL 404s (#1709).
        downloads_url = str(
            link.get("direct_asset_url") or link.get("url") or ""
        )
        parts = urllib.parse.urlparse(downloads_url)
        if parts.scheme != "https" or parts.hostname != "gitlab.com":
            outcome.status = "failed"
            outcome.ledger.append(
                f"{pin.name}: asset {name!r} download URL is not on "
                f"gitlab.com: {downloads_url!r}"
            )
            return outcome
        try:
            digest, size = download(downloads_url)
        except Exception as error:  # noqa: BLE001 - ledger, then abort
            outcome.status = "failed"
            outcome.ledger.append(
                f"{pin.name}: download of {name} via {downloads_url} "
                f"failed: {error}"
            )
            return outcome
        outcome.ledger.append(
            f"{pin.name}: {name} recorded on first sight "
            f"(sha256 {digest}, {size} bytes)"
        )
        new_assets[name] = {"url": downloads_url, "sha256": digest, "size": size}
    outcome.status = "bumped"
    outcome.new_entry = {
        "user": pin.user,
        "repo": pin.repo,
        "version": latest_tag,
        "assets": new_assets,
    }
    outcome.ledger.append(f"{pin.name}: pin bumped {pin.version} -> {latest_tag}")
    return outcome


def _evaluate_codeberg_tool(
    pin: ToolPin, fetch_json: FetchJson, download: Download
) -> ToolOutcome:
    """Auto-track a Codeberg-hosted pin.

    Same verification shape as the GitLab path (owner decision
    2026-12-17): Codeberg publishes no asset digests, so a newer
    release is downloaded once and its digest/size become the pin;
    while the pin is current, the pinned asset is re-downloaded
    once per run and any digest/size change under the same version
    fails verification.
    """
    outcome = ToolOutcome(name=pin.name, status="current")
    api = (
        f"https://codeberg.org/api/v1/repos/{pin.user}/{pin.repo}"
        "/releases?limit=100"
    )
    try:
        releases = fetch_json(api)
    except Exception as error:  # noqa: BLE001 - ledger, then abort
        outcome.status = "failed"
        outcome.ledger.append(f"{pin.name}: Codeberg releases query failed: {error}")
        return outcome
    if not isinstance(releases, list):
        outcome.status = "failed"
        outcome.ledger.append(
            f"{pin.name}: Codeberg API returned a non-list payload for {api}"
        )
        return outcome
    # Same candidate selection as check-upstream (see the GitLab
    # path): patch-bundle releases only, plain tags above channel
    # tags, version order before publication time.
    published = [
        release
        for release in releases
        if isinstance(release, dict)
        and release.get("published_at")
        and not release.get("draft")
        and any(
            _is_patch_asset_name(asset.get("name"))
            for asset in release.get("assets") or []
            if isinstance(asset, dict)
        )
    ]
    published.sort(
        key=lambda release: _release_order_key(
            release.get("tag_name"), release.get("published_at")
        ),
        reverse=True,
    )
    if not published:
        outcome.status = "failed"
        outcome.ledger.append(
            f"{pin.name}: Codeberg project has no published release "
            "with a patch bundle"
        )
        return outcome
    release = published[0]
    latest_tag = str(release.get("tag_name") or "").strip()
    if not latest_tag:
        outcome.status = "failed"
        outcome.ledger.append(f"{pin.name}: latest Codeberg release has no tag_name")
        return outcome
    if _version_key(latest_tag) <= _version_key(pin.version):
        for asset_name, recorded in pin.assets.items():
            url = str(recorded.url or "")
            parts = urllib.parse.urlparse(url)
            if parts.scheme != "https" or parts.hostname != "codeberg.org":
                outcome.status = "failed"
                outcome.ledger.append(
                    f"{pin.name}: pinned asset {asset_name!r} has no "
                    "codeberg.org URL to re-check"
                )
                return outcome
            try:
                digest, size = download(url)
            except Exception as error:  # noqa: BLE001 - ledger, then abort
                outcome.status = "failed"
                outcome.ledger.append(
                    f"{pin.name}: re-check download of {asset_name} "
                    f"failed: {error}"
                )
                return outcome
            if digest != recorded.sha256 or (
                recorded.size is not None and size != recorded.size
            ):
                outcome.status = "failed"
                outcome.ledger.append(
                    f"{pin.name}: pinned asset {asset_name} changed "
                    f"under the same version {pin.version}: recorded "
                    f"sha256 {recorded.sha256} "
                    f"({recorded.size} bytes), now {digest} "
                    f"({size} bytes); pin left unchanged"
                )
                return outcome
        outcome.ledger.append(
            f"{pin.name}: pin {pin.version} is current (latest: "
            f"{latest_tag}); pinned bytes unchanged"
        )
        return outcome

    assets = {
        str(asset.get("name") or ""): asset
        for asset in release.get("assets") or []
        if isinstance(asset, dict)
    }
    new_assets: dict[str, Any] = {}
    for asset_name in pin.assets:
        candidates = _candidate_asset_names(asset_name, pin.version, latest_tag)
        found = [name for name in candidates if name in assets]
        if len(found) != 1:
            outcome.status = "failed"
            outcome.ledger.append(
                f"{pin.name}: asset {asset_name!r} not found under an "
                f"expected name in {latest_tag} (looked for "
                f"{candidates}); a rename beyond the version "
                "substitution needs human review"
            )
            return outcome
        name = found[0]
        downloads_url = str(assets[name].get("browser_download_url") or "")
        parts = urllib.parse.urlparse(downloads_url)
        if parts.scheme != "https" or parts.hostname != "codeberg.org":
            outcome.status = "failed"
            outcome.ledger.append(
                f"{pin.name}: asset {name!r} download URL is not on "
                f"codeberg.org: {downloads_url!r}"
            )
            return outcome
        try:
            digest, size = download(downloads_url)
        except Exception as error:  # noqa: BLE001 - ledger, then abort
            outcome.status = "failed"
            outcome.ledger.append(
                f"{pin.name}: download of {name} via {downloads_url} "
                f"failed: {error}"
            )
            return outcome
        outcome.ledger.append(
            f"{pin.name}: {name} recorded on first sight "
            f"(sha256 {digest}, {size} bytes)"
        )
        new_assets[name] = {"url": downloads_url, "sha256": digest, "size": size}
    outcome.status = "bumped"
    outcome.new_entry = {
        "user": pin.user,
        "repo": pin.repo,
        "version": latest_tag,
        "assets": new_assets,
    }
    outcome.ledger.append(f"{pin.name}: pin bumped {pin.version} -> {latest_tag}")
    return outcome


def evaluate_tool(
    pin: ToolPin, fetch_json: FetchJson, download: Download
) -> ToolOutcome:
    outcome = ToolOutcome(name=pin.name, status="current")
    hosts = {
        urllib.parse.urlparse(asset.url).hostname for asset in pin.assets.values()
    }
    if hosts == {"gitlab.com"}:
        return _evaluate_gitlab_tool(pin, fetch_json, download)
    if hosts == {"codeberg.org"}:
        return _evaluate_codeberg_tool(pin, fetch_json, download)
    if hosts != {"github.com"}:
        # No verification route exists for this host.  That is a
        # failure to verify, not "current" (P-19): reporting it as
        # current hid the paresh pin behind a green ledger.
        outcome.status = "failed"
        outcome.ledger.append(
            f"{pin.name}: pin {pin.version} assets are hosted on "
            f"{', '.join(sorted(h or '?' for h in hosts))}, which has "
            "no two-route verification path; pin left unchanged"
        )
        return outcome
    api = f"https://api.github.com/repos/{pin.user}/{pin.repo}"
    try:
        release = fetch_json(f"{api}/releases/latest")
    except Exception as error:  # noqa: BLE001 - ledger, then abort
        outcome.status = "failed"
        outcome.ledger.append(f"{pin.name}: latest-release query failed: {error}")
        return outcome
    latest_tag = str(release.get("tag_name") or "").strip()
    if not latest_tag:
        outcome.status = "failed"
        outcome.ledger.append(f"{pin.name}: latest release has no tag_name")
        return outcome
    if _version_key(latest_tag) <= _version_key(pin.version):
        outcome.ledger.append(
            f"{pin.name}: pin {pin.version} is current (latest: {latest_tag})"
        )
        return outcome

    release_assets = {
        str(asset.get("name") or ""): asset
        for asset in release.get("assets") or []
        if isinstance(asset, dict)
    }
    new_assets: dict[str, Any] = {}
    for asset_name, pinned in pin.assets.items():
        candidates = _candidate_asset_names(asset_name, pin.version, latest_tag)
        found = [name for name in candidates if name in release_assets]
        if len(found) != 1:
            outcome.status = "failed"
            outcome.ledger.append(
                f"{pin.name}: asset {asset_name!r} not found under an "
                f"expected name in {latest_tag} (looked for "
                f"{candidates}); a rename beyond the version "
                "substitution needs human review"
            )
            return outcome
        remote = release_assets[found[0]]
        api_digest = str(remote.get("digest") or "").removeprefix("sha256:").lower()
        if not re.fullmatch(r"[0-9a-f]{64}", api_digest):
            outcome.status = "failed"
            outcome.ledger.append(
                f"{pin.name}: GitHub API reports no SHA-256 digest "
                f"for {found[0]}; two-route verification impossible"
            )
            return outcome
        url = str(remote.get("browser_download_url") or "")
        try:
            measured_digest, measured_size = download(url)
        except Exception as error:  # noqa: BLE001 - ledger, then abort
            outcome.status = "failed"
            outcome.ledger.append(
                f"{pin.name}: download of {found[0]} failed: {error}"
            )
            return outcome
        api_size = remote.get("size")
        if measured_digest != api_digest or (
            isinstance(api_size, int) and api_size != measured_size
        ):
            outcome.status = "failed"
            outcome.ledger.append(
                f"{pin.name}: digest/size disagreement for "
                f"{found[0]}: API reports {api_digest} "
                f"({api_size} bytes), download measured "
                f"{measured_digest} ({measured_size} bytes)"
            )
            return outcome
        outcome.ledger.append(
            f"{pin.name}: {found[0]} verified by both routes "
            f"(sha256 {measured_digest}, {measured_size} bytes)"
        )
        new_assets[found[0]] = {
            "url": url,
            "sha256": measured_digest,
            "size": measured_size,
        }
    outcome.status = "bumped"
    outcome.new_entry = {
        "user": pin.user,
        "repo": pin.repo,
        "version": latest_tag,
        "assets": new_assets,
    }
    outcome.ledger.append(
        f"{pin.name}: pin bumped {pin.version} -> {latest_tag}"
    )
    return outcome


def run(
    *,
    manifest: Path | None = None,
    fetch_json: FetchJson = _fetch_json,
    download: Download = _download,
) -> int:
    location = manifest or tool_manifest.manifest_path()
    try:
        pins = tool_manifest.load_manifest(location)
        raw = json.loads(location.read_text(encoding="utf-8"))
    except Exception as error:  # noqa: BLE001 - infrastructure, not verification
        print(f"Tool manifest could not be loaded (infrastructure error): {error}")
        return EXIT_INFRASTRUCTURE

    outcomes = [
        evaluate_tool(pin, fetch_json, download) for pin in pins.values()
    ]
    for outcome in outcomes:
        for line in outcome.ledger:
            print(line)

    failed = [outcome for outcome in outcomes if outcome.status == "failed"]
    bumped = [outcome for outcome in outcomes if outcome.status == "bumped"]
    if not bumped:
        if failed:
            print(
                "Tool manifest NOT updated: "
                + ", ".join(outcome.name for outcome in failed)
                + " failed verification and nothing verified to apply."
            )
            return EXIT_FAILED
        print("Tool manifest already current; nothing changed.")
        return EXIT_CURRENT

    for outcome in bumped:
        raw["tools"][outcome.name] = outcome.new_entry
    temporary = location.with_name(f".{location.name}.part")
    temporary.write_text(
        json.dumps(raw, sort_keys=True, separators=(",", ":")) + "\n",
        encoding="utf-8",
    )
    # The rewritten manifest must pass the same validation as any
    # other before it replaces the pin file.
    try:
        tool_manifest.load_manifest(temporary)
    except Exception as error:  # noqa: BLE001 - infrastructure, not verification
        temporary.unlink(missing_ok=True)
        print(f"Rewritten manifest failed validation (infrastructure error): {error}")
        return EXIT_INFRASTRUCTURE
    temporary.replace(location)
    print(
        "Tool manifest updated: "
        + ", ".join(
            f"{outcome.name} -> {outcome.new_entry['version']}" for outcome in bumped
        )
    )
    if failed:
        # Per-tool partial application (P-20): verified bumps land
        # even while another tool is stuck; the exit code still
        # tells the workflow to file the rejection issue.
        print(
            "Tool manifest partially updated: "
            + ", ".join(outcome.name for outcome in failed)
            + " failed verification and kept the old pin."
        )
        return EXIT_PARTIAL
    return EXIT_BUMPED


def main() -> int:
    try:
        return run()
    except Exception as error:  # noqa: BLE001 - infrastructure, not verification
        print(f"Tool manifest update failed (infrastructure error): {error}")
        return EXIT_INFRASTRUCTURE


if __name__ == "__main__":
    raise SystemExit(main())
