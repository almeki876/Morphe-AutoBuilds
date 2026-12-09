"""Check every patch source declared in sources/*.json for a new release.

GitHub/GitLab Releases are authoritative and prereleases are included. Tag-only
refs are deliberately ignored because the build requires Release assets.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, urlopen


ROOT = Path(__file__).resolve().parent.parent
SOURCES_DIR = ROOT / "sources"
STATE_FILE = ROOT / "last-tags.json"


def _is_patch_asset_name(name: object) -> bool:
    """Match the same patch bundle formats accepted by download_all_tools.py."""
    normalized = str(name or "").casefold()
    return normalized.endswith((".mpp", ".rvp")) or (
        normalized.endswith(".jar") and "patch" in normalized
    )


def _github_release_has_patch_bundle(release: dict) -> bool:
    return any(
        _is_patch_asset_name(asset.get("name"))
        for asset in release.get("assets", [])
        if isinstance(asset, dict)
    )


def _gitlab_release_has_patch_bundle(release: dict) -> bool:
    assets = release.get("assets", {})
    if not isinstance(assets, dict):
        return False
    return any(
        _is_patch_asset_name(link.get("name"))
        for link in assets.get("links", [])
        if isinstance(link, dict)
    )


def latest_tag(owner: str, repo: str) -> str:
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "Morphe-AutoBuilds",
    }
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = Request(
        f"https://api.github.com/repos/{owner}/{repo}/releases?per_page=100",
        headers=headers,
    )
    try:
        with urlopen(request, timeout=30) as response:
            releases = json.load(response)
    except HTTPError as error:
        # GitHub's error body says why the request failed (rate limit vs.
        # blocked/private repository); the bare status code cannot
        # distinguish them, so keep the body's message in the log.
        detail = ""
        try:
            body = json.loads(error.read().decode("utf-8", errors="replace"))
            if isinstance(body, dict):
                detail = str(body.get("message") or "").strip()
        except (OSError, json.JSONDecodeError):
            detail = ""
        print(
            f"ERROR: {owner}/{repo}: GitHub API returned {error.code}: "
            f"{detail or '(no message in response body)'}"
        )
        raise
    releases = [
        release
        for release in releases
        if release.get("published_at") and _github_release_has_patch_bundle(release)
    ]
    releases.sort(key=lambda release: release["published_at"], reverse=True)
    return releases[0]["tag_name"] if releases else ""


def latest_gitlab_tag(owner: str, repo: str) -> str:
    project = quote(f"{owner}/{repo}", safe="")
    request = Request(
        f"https://gitlab.com/api/v4/projects/{project}/releases?per_page=100",
        headers={"User-Agent": "Morphe-AutoBuilds"},
    )
    with urlopen(request, timeout=30) as response:
        releases = json.load(response)
    releases = [
        release
        for release in releases
        if release.get("released_at") and _gitlab_release_has_patch_bundle(release)
    ]
    releases.sort(key=lambda release: release["released_at"], reverse=True)
    return releases[0]["tag_name"] if releases else ""


def iter_sources() -> list[dict]:
    sources = []
    for source_path in sorted(SOURCES_DIR.glob("*.json")):
        repositories = json.loads(source_path.read_text(encoding="utf-8"))
        if not isinstance(repositories, list) or len(repositories) < 3:
            continue
        patch = repositories[2]
        sources.append({
            "name": str(repositories[0].get("name") or source_path.stem),
            "owner": str(patch["user"]),
            "repo": str(patch["repo"]),
            "ref": str(patch.get("tag") or "latest"),
            "gitlab": bool(patch.get("gitlab")),
        })
    return sources


def resolve_source_tag(source: dict) -> str:
    if source["ref"] != "latest":
        return source["ref"]
    if source["gitlab"]:
        return latest_gitlab_tag(source["owner"], source["repo"])
    return latest_tag(source["owner"], source["repo"])


def main() -> int:
    try:
        state = json.loads(STATE_FILE.read_text(encoding="utf-8"))
    except FileNotFoundError:
        state = {}
    except json.JSONDecodeError as e:
        # Fail closed (RC-E E-CORE-1): corruption read as {} marks
        # every source "updated" and can feed a persist that loses
        # the recorded tags permanently.
        raise SystemExit(
            f"last-tags.json is corrupt ({e}); refusing to treat "
            "recorded state as empty."
        ) from e
    if not isinstance(state, dict):
        state = {}

    updated_sources: list[str] = []
    source_tags: dict[str, str] = {}
    for source_spec in iter_sources():
        source = source_spec["name"]
        try:
            current = resolve_source_tag(source_spec)
        except Exception as error:
            print(f"WARNING: {source}: could not fetch release: {error}")
            continue

        source_tags[source] = current

        previous = state.get(source, "")
        if source_spec["ref"] != "latest":
            print(f"PINNED: {source}: {current} (automatic update detection disabled)")
        elif current and current != previous:
            updated_sources.append(source)
            print(f"UPDATED: {source}: {previous or '(untracked)'} -> {current}")
        elif current:
            print(f"UNCHANGED: {source}: {current}")
        else:
            print(f"WARNING: {source}: no published release found")

    output_file = os.environ.get("GITHUB_OUTPUT")
    if output_file:
        with open(output_file, "a", encoding="utf-8") as output:
            output.write(f"any_updated={'true' if updated_sources else 'false'}\n")
            output.write(f"updated_sources={','.join(sorted(updated_sources))}\n")
            output.write(f"source_tags={json.dumps(source_tags, separators=(',', ':'))}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
