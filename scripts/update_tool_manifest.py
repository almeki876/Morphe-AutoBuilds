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

Pins whose assets are not hosted on github.com (e.g. the GitLab
paresh-patches source) are skipped, not failed: the GitHub API can
never verify them, and failing on them would block every verified
bump behind a permanent 404 (issue #1678).  Their pins stay
fail-closed and are bumped by hand.

Exit codes: 0 = every pin already current, nothing changed;
3 = at least one pin was bumped and the manifest rewritten;
1 = verification failed, nothing changed;
2 = infrastructure error (manifest unreadable/invalid, rewritten
manifest failed re-validation, or another error outside per-tool
verification), nothing changed.  HQ-L-39: 1 and 2 must differ so a
workflow can tell "upstream did not verify" from "our own setup is
broken".  Required workflow mapping (operations.yml, not edited
here): 0/3 = success paths as today; 1 = open/update the rejection
issue as today; 2 = fail the job loudly as an infrastructure error
(do NOT file it as a verification rejection).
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

EXIT_CURRENT = 0
EXIT_BUMPED = 3
EXIT_FAILED = 1
EXIT_INFRASTRUCTURE = 2

FetchJson = Callable[[str], dict]
Download = Callable[[str], tuple[str, int]]


class UpdateError(RuntimeError):
    """One tool's update could not be verified."""


def _version_key(tag: str) -> tuple[int, ...]:
    return tuple(int(part) for part in re.findall(r"\d+", tag))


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
    status: str  # "current" | "bumped" | "failed" | "skipped"
    ledger: list[str] = field(default_factory=list)
    new_entry: dict[str, Any] | None = None


def _fetch_json(url: str) -> dict:
    request = urllib.request.Request(
        url,
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": "Morphe-AutoBuilds-tool-manifest",
            **(
                {"Authorization": f"Bearer {token}"}
                if (token := os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN"))
                else {}
            ),
        },
    )
    with urllib.request.urlopen(request, timeout=60) as response:
        payload = json.load(response)
    if not isinstance(payload, dict):
        raise UpdateError(f"GitHub API returned a non-object payload for {url}")
    return payload


def _download(url: str) -> tuple[str, int]:
    """Download one asset to a temp file; return (sha256, size)."""
    with tempfile.TemporaryDirectory(prefix="morphe-tool-") as tmp:
        target = Path(tmp) / "asset"
        request = urllib.request.Request(
            url, headers={"User-Agent": "Morphe-AutoBuilds-tool-manifest"}
        )
        with urllib.request.urlopen(request, timeout=300) as response, target.open("wb") as out:
            while chunk := response.read(1024 * 1024):
                out.write(chunk)
        return tool_manifest.sha256_file(target), target.stat().st_size


def evaluate_tool(
    pin: ToolPin, fetch_json: FetchJson, download: Download
) -> ToolOutcome:
    outcome = ToolOutcome(name=pin.name, status="current")
    # Pins whose assets are not hosted on github.com (e.g. the GitLab
    # paresh-patches source) can never be verified through the GitHub
    # API: querying it returns 404 forever, and the all-or-nothing run
    # then blocks every verified bump behind it (issue #1678).  Such
    # pins stay fail-closed at their pinned digest and are bumped by
    # hand; they are not a verification failure.
    hosts = {
        urllib.parse.urlparse(asset.url).hostname for asset in pin.assets.values()
    }
    if hosts != {"github.com"}:
        outcome.status = "skipped"
        outcome.ledger.append(
            f"{pin.name}: pin {pin.version} is not auto-tracked "
            f"(assets hosted on {', '.join(sorted(h or '?' for h in hosts))}, "
            "not github.com); pin left unchanged"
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

    if any(outcome.status == "failed" for outcome in outcomes):
        print("Tool manifest NOT updated: at least one tool failed verification.")
        return EXIT_FAILED
    bumped = [outcome for outcome in outcomes if outcome.status == "bumped"]
    if not bumped:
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
    return EXIT_BUMPED


def main() -> int:
    try:
        return run()
    except Exception as error:  # noqa: BLE001 - infrastructure, not verification
        print(f"Tool manifest update failed (infrastructure error): {error}")
        return EXIT_INFRASTRUCTURE


if __name__ == "__main__":
    raise SystemExit(main())
