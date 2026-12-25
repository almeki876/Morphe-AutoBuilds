"""Check every patch source declared in sources/*.json for a new release.

GitHub/GitLab/Codeberg Releases are authoritative and prereleases are
included. Tag-only
refs are deliberately ignored because the build requires Release assets.

Health contract (P-11): a source that cannot be fetched, has no published
release, or is declared in an invalid source file is a failure, not a silent
"no update".  Every run writes the dispatch outputs (``any_updated``,
``updated_sources``, ``source_tags``) plus health outputs
(``source_health_ok``, ``failed_sources``, ``source_failures``,
``invalid_source_files``, ``source_health_issue_title``) to GITHUB_OUTPUT,
writes an issue-ready summary to ``upstream-source-health.md``, and only
then exits 1 when any source failed.  The caller must therefore run this
step with ``continue-on-error: true``, dispatch builds from the outputs,
and afterwards report via
``close_resolved_build_issues.py --sync-source-health`` so detected
updates are never blocked by an unrelated broken source.  A partial
failure (some sources resolved, no invalid source files) is a recorded
exclusion alerted through the health issue, not a failed slot: failing
the whole 23:00 run for one dead source made the delayed backup
schedule re-run the entire heavy check (2026-12-23, gindoki19 upstream
account vanished).  The sync step still fails the job when no source
resolved at all or a source file is invalid.

Crash contract (P-11 residual): a crash before the outputs are written
(corrupt ``last-tags.json``, an unexpected exception) must not vanish
behind ``continue-on-error``.  ``main()`` therefore writes failure
health outputs (``source_health_ok=false`` with the crash as the named
failure) before re-raising, so the caller's sync step files the health
issue and reddens the job.  A crash that prevents even that write
(import failure, unwritable GITHUB_OUTPUT) leaves the health output
empty, which the caller's stage gate treats as a stage failure.
"""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, urlopen

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.versioning import version_name_order_key


ROOT = Path(__file__).resolve().parent.parent
SOURCES_DIR = ROOT / "sources"
STATE_FILE = ROOT / "last-tags.json"
# Single tracking issue for source-check failures; the sync step in
# close_resolved_build_issues.py uses the same title.
SOURCE_HEALTH_ISSUE_TITLE = "[Source Check] Patch source update check is failing"


def _is_patch_asset_name(name: object) -> bool:
    """Match the same patch bundle formats accepted by download_all_tools.py."""
    normalized = str(name or "").casefold()
    return normalized.endswith((".mpp", ".rvp")) or (
        normalized.endswith(".jar") and "patch" in normalized
    )


def _release_order_key(tag: object, published_at: object) -> tuple:
    """Order releases by version first, publication time second.

    PDCA P-37: selecting purely by publication time made an old-line
    hotfix (``v1.9.1`` published after ``v2.0.0``) look like the
    newest release.  Against a recorded ``v2.0.0`` that read as
    UPDATED every cycle while the state guard refused to rewind the
    record -- an endless rebuild loop -- and against a recorded
    ``v1.9.0`` it built the hotfix and never saw ``v2.0.0`` at all.
    Version order decides; publication time only breaks ties (and
    orders tags with no numeric component).

    Channel-prefixed tags (``integration-v1.0.1-dev.2``) are a
    separate release line, not a newer version of the plain line:
    gin-patches' integration line outranked its current plain
    ``v0.2.0`` by version number alone and the source resolved to a
    stale December bundle.  Plain version tags (``v1.2.3`` /
    ``1.2.3``) therefore rank above channel-prefixed ones; a repo
    publishing only channel tags still resolves among themselves.
    """
    text = str(tag or "")
    plain = re.match(r"v?\d", text, re.IGNORECASE) is not None
    key = version_name_order_key(text)
    return (plain, key is not None, key or ((0,), 0, 0), str(published_at or ""))


def _is_older_than_recorded(current: str, previous: str) -> bool:
    """True when the resolved tag is older than the recorded tag.

    Both sides use the release order (plain tags above channel tags,
    then version order) -- the same ordering selection uses.  A bare
    version-key comparison ranked the recorded channel tag
    ``test-212`` (components ``(212,)``) above the plain ``v1.72.5``
    release selection had picked, so that update was suppressed as a
    rollback every cycle (ajstrick81, 2026-12-25).
    """
    if not previous or current == previous:
        return False
    return _release_order_key(current, "") < _release_order_key(previous, "")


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


def _codeberg_release_has_patch_bundle(release: dict) -> bool:
    # Codeberg (Gitea/Forgejo) release payloads carry a flat assets
    # list with name/browser_download_url, the GitHub shape.
    return _github_release_has_patch_bundle(release)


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
    releases.sort(
        key=lambda release: _release_order_key(
            release.get("tag_name"), release.get("published_at")
        ),
        reverse=True,
    )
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
        if release.get("released_at")
        and not release.get("upcoming_release")
        and _gitlab_release_has_patch_bundle(release)
    ]
    releases.sort(
        key=lambda release: _release_order_key(
            release.get("tag_name"), release.get("released_at")
        ),
        reverse=True,
    )
    return releases[0]["tag_name"] if releases else ""


def latest_codeberg_tag(owner: str, repo: str) -> str:
    # Same selection as the GitLab path: prereleases (dev builds)
    # are included and version order decides, publication time only
    # breaks ties.  Drafts are never published releases.
    request = Request(
        f"https://codeberg.org/api/v1/repos/{owner}/{repo}"
        "/releases?limit=100",
        headers={"User-Agent": "Morphe-AutoBuilds"},
    )
    with urlopen(request, timeout=30) as response:
        releases = json.load(response)
    releases = [
        release
        for release in releases
        if release.get("published_at")
        and not release.get("draft")
        and _codeberg_release_has_patch_bundle(release)
    ]
    releases.sort(
        key=lambda release: _release_order_key(
            release.get("tag_name"), release.get("published_at")
        ),
        reverse=True,
    )
    return releases[0]["tag_name"] if releases else ""


def iter_sources_with_errors() -> tuple[list[dict], list[dict]]:
    """Return (valid sources, failures) for sources/*.json.

    An invalid source file used to be skipped silently (or crash the
    whole check), so its source vanished from update detection while
    the run stayed green.  Every invalid file is now a named failure.
    """
    sources = []
    failures = []
    for source_path in sorted(SOURCES_DIR.glob("*.json")):
        try:
            repositories = json.loads(source_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as error:
            failures.append({
                "source": source_path.stem,
                "reason": f"invalid source file {source_path.name}: {error}",
            })
            continue
        if not isinstance(repositories, list) or len(repositories) < 3:
            failures.append({
                "source": source_path.stem,
                "reason": (
                    f"invalid source file {source_path.name}: expected a list "
                    "of at least 3 repository entries"
                ),
            })
            continue
        meta, patch = repositories[0], repositories[2]
        if not isinstance(meta, dict) or not isinstance(patch, dict):
            failures.append({
                "source": source_path.stem,
                "reason": (
                    f"invalid source file {source_path.name}: entries must "
                    "be objects"
                ),
            })
            continue
        owner = str(patch.get("user") or "").strip()
        repo = str(patch.get("repo") or "").strip()
        if not owner or not repo:
            failures.append({
                "source": source_path.stem,
                "reason": (
                    f"invalid source file {source_path.name}: patch entry "
                    "is missing user/repo"
                ),
            })
            continue
        sources.append({
            "name": str(meta.get("name") or source_path.stem),
            "owner": owner,
            "repo": repo,
            "ref": str(patch.get("tag") or "latest"),
            "gitlab": bool(patch.get("gitlab")),
            "codeberg": bool(patch.get("codeberg")),
        })
    return sources, failures


def iter_sources() -> list[dict]:
    sources, failures = iter_sources_with_errors()
    for failure in failures:
        print(f"WARNING: {failure['source']}: {failure['reason']}")
    return sources


def _cap_to_manifest_pin(source: dict, tag: str) -> str:
    """Hold a manifest-pinned patch source at its verified pin.

    paresh-patches is pinned in tools-manifest.json because GitLab
    publishes no asset digests (P-19): a newer upstream tag is only
    adopted after the tool-manifest auto-follow records it on first
    sight (owner decision 2026-12-17) and bumps the pin.  Resolving the source
    tag past the pin before that made the download gate refuse the
    unpinned bundle, left tools/paresh empty, and the bundle-cache
    completeness gate then failed the whole run -- including apps
    that do not use paresh (2026-12-16 23:00 cycle: upstream
    v1.20.1-dev.1 vs pin v1.20.1, gboard/tasker unpublished).
    Until the pin moves, the source tag is the pin.
    """
    from src import tool_manifest

    pin = tool_manifest.tool_for_repo(source["owner"], source["repo"])
    if pin is None or tag == pin.version:
        return tag
    print(
        f"INFO: source '{source['name']}': upstream tag {tag} is not "
        f"the verified tools-manifest pin {pin.version}; holding at "
        "the pin until the pin auto-follow verifies the new release"
    )
    return pin.version


def resolve_source_tag(source: dict) -> str:
    if source["ref"] != "latest":
        tag = source["ref"]
    elif source.get("codeberg"):
        tag = latest_codeberg_tag(source["owner"], source["repo"])
    elif source["gitlab"]:
        tag = latest_gitlab_tag(source["owner"], source["repo"])
    else:
        tag = latest_tag(source["owner"], source["repo"])
    return _cap_to_manifest_pin(source, tag)


# Set once the dispatch/health outputs have been written, so the
# crash handler in main() never writes a second, contradictory set.
_OUTPUTS_WRITTEN = False


def _run() -> int:
    global _OUTPUTS_WRITTEN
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
        # Valid JSON, wrong shape: same corruption as unparseable
        # JSON, same refusal (PDCA P-32).
        raise SystemExit(
            "last-tags.json is corrupt (not a JSON object); "
            "refusing to treat recorded state as empty."
        )

    sources, failures = iter_sources_with_errors()
    invalid_source_files = sorted({failure["source"] for failure in failures})
    for failure in failures:
        print(f"ERROR: {failure['source']}: {failure['reason']}")

    updated_sources: list[str] = []
    source_tags: dict[str, str] = {}
    for source_spec in sources:
        source = source_spec["name"]
        try:
            current = resolve_source_tag(source_spec)
        except Exception as error:
            print(f"ERROR: {source}: could not fetch release: {error}")
            failures.append({
                "source": source,
                "reason": f"could not fetch release: {error}",
            })
            continue

        previous = state.get(source, "")
        if source_spec["ref"] != "latest":
            source_tags[source] = current
            print(f"PINNED: {source}: {current} (automatic update detection disabled)")
        elif not current:
            # No release with a patch bundle: the source cannot be
            # built or update-checked, so it is unhealthy, and it must
            # not enter source_tags as a resolved (empty) tag.
            print(f"ERROR: {source}: no published release found")
            failures.append({
                "source": source,
                "reason": "no published release with a patch bundle found",
            })
        elif _is_older_than_recorded(current, previous):
            # PDCA P-37: a resolved tag older than the recorded one
            # (old-line hotfix, withdrawn release) is not an update.
            # Marking it UPDATED rebuilt the source every cycle while
            # the persist guard refused to rewind the record.  The
            # recorded tag still goes into source_tags (reaudit-2
            # M-2): omitting the source made downstream resolution
            # re-resolve it and revive the old bundle in any build
            # dispatched for other reasons.
            source_tags[source] = previous
            print(
                f"WARNING: {source}: resolved tag {current} is older "
                f"than recorded {previous}; not treating as an update"
            )
        elif current != previous:
            source_tags[source] = current
            updated_sources.append(source)
            print(f"UPDATED: {source}: {previous or '(untracked)'} -> {current}")
        else:
            source_tags[source] = current
            print(f"UNCHANGED: {source}: {current}")

    failures.sort(key=lambda failure: (failure["source"], failure["reason"]))
    failed_sources = sorted({failure["source"] for failure in failures})
    health_ok = not failures

    lines = [
        f"any_updated={'true' if updated_sources else 'false'}",
        f"updated_sources={','.join(sorted(updated_sources))}",
        f"source_tags={json.dumps(source_tags, separators=(',', ':'))}",
        f"source_health_ok={str(health_ok).lower()}",
        f"failed_sources={','.join(failed_sources)}",
        f"source_failures={json.dumps(failures, separators=(',', ':'))}",
        f"invalid_source_files={json.dumps(invalid_source_files, separators=(',', ':'))}",
        f"source_resolved_count={len(source_tags)}",
        f"source_health_issue_title={SOURCE_HEALTH_ISSUE_TITLE}",
    ]
    output_file = os.environ.get("GITHUB_OUTPUT")
    if output_file:
        with open(output_file, "a", encoding="utf-8") as output:
            output.write("\n".join(lines) + "\n")
    else:
        print("\n".join(lines))
    _OUTPUTS_WRITTEN = True

    _write_health_summary(failures, len(sources))
    if not health_ok:
        print(
            "::error::Patch source check failed for: "
            + ", ".join(failed_sources)
            + ". Detected updates were still written to the outputs; "
            "the caller must dispatch them, then report this failure."
        )
    return 0 if health_ok else 1


def _write_health_summary(failures: list[dict], checked: int) -> None:
    """Write the issue-ready health summary (best effort)."""
    runner_temp = os.environ.get("RUNNER_TEMP", "").strip()
    path = Path(
        os.environ.get("UPSTREAM_SOURCE_HEALTH_FILE")
        or (Path(runner_temp) / "upstream-source-health.md" if runner_temp else "upstream-source-health.md")
    )
    if failures:
        report = [
            "## Patch source check",
            "",
            "These patch sources could not be checked, so updates from "
            "them would not be detected:",
            "",
        ]
        report += [
            f"- **{failure['source']}**: {failure['reason']}"
            for failure in failures
        ]
    else:
        report = [
            "## Patch source check",
            "",
            f"All {checked} patch sources resolved successfully.",
        ]
    try:
        path.write_text("\n".join(report) + "\n", encoding="utf-8")
    except OSError as error:
        print(f"WARNING: could not write {path}: {error}")


def _write_crash_outputs(error: BaseException) -> None:
    """Write failure health outputs for a pre-output crash.

    No updates are claimed (``any_updated=false``): detection did
    not complete, so nothing may dispatch from this check.  The
    crash itself is the named failure, so the caller's
    ``--sync-source-health`` step files/updates the health issue
    and exits non-zero instead of the crash vanishing behind
    ``continue-on-error``.
    """
    reason = (
        "patch source check crashed before writing outputs: "
        f"{type(error).__name__}: {error}"
    )
    failures = [{"source": "(source check)", "reason": reason}]
    lines = [
        "any_updated=false",
        "updated_sources=",
        "source_tags={}",
        "source_health_ok=false",
        "failed_sources=(source check)",
        f"source_failures={json.dumps(failures, separators=(',', ':'))}",
        "invalid_source_files=[]",
        f"source_health_issue_title={SOURCE_HEALTH_ISSUE_TITLE}",
    ]
    output_file = os.environ.get("GITHUB_OUTPUT")
    if output_file:
        with open(output_file, "a", encoding="utf-8") as output:
            output.write("\n".join(lines) + "\n")
    else:
        print("\n".join(lines))
    _write_health_summary(failures, 0)
    print(f"::error::{reason}")


def main() -> int:
    global _OUTPUTS_WRITTEN
    _OUTPUTS_WRITTEN = False
    try:
        return _run()
    except (Exception, SystemExit) as error:
        # A SystemExit with a success code is not a crash.
        if isinstance(error, SystemExit) and error.code in (None, 0):
            raise
        if not _OUTPUTS_WRITTEN:
            # If even this write fails, the exception propagates
            # and the caller sees an empty health output, which
            # its stage gate treats as a stage failure.
            _write_crash_outputs(error)
        raise


if __name__ == "__main__":
    raise SystemExit(main())
