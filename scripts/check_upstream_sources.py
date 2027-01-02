"""Check every patch source declared in sources/*.json for a new release.

GitHub/GitLab/Codeberg Releases are authoritative and prereleases are
included unless the source opts out with ``include_prereleases: false``
(swiftkey-gigaam: its beta bundles target a different package, and the
check resolving a beta tag overrode the download side's stable-only
selection via SOURCE_TAG, 2026-12-26 #1756). Tag-only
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

Detection-health contract (2026-12-25, owner order): a source whose
registered config/state no longer matches upstream reality must not
pass silently.  Each of these is a named health failure (health
issue + recorded exclusion; detected updates still dispatch):
a newer plain-version release with no accepted patch bundle (asset
format/naming change, e.g. revanced-anddea v5.0.0 shipping only
``.reseam`` while detection kept reporting the old bundle tag as
UNCHANGED), a resolved tag older than the recorded tag whose
recorded release still exists or whose withdrawal cannot be proven
(channel/test tag stuck, ordering mismatch), an upstream
tag held back by a tools-manifest pin the auto-follow did not move
(pin lag), an upstream repository that redirects to a different
owner/repo than ``sources/*.json`` registers (moved/renamed; the
issue names the exact correction, identity is never guessed), and
duplicate registered source names.  Safe auto-correction stays with
the existing mechanisms (pin auto-follow, state persist); ambiguous
identity changes surface as errors for a decision.  One proven
exception (2026-12-29 #1784/#1787): when the resolved tag is older
than the recorded tag AND the recorded release is proven withdrawn
(the host's release-by-tag endpoint answers 404 for the recorded
tag, while the same repository just resolved a bundle release), the
resolved tag is adopted as an update with a health note instead of
a failure -- keeping the dead recorded tag in ``source_tags`` made
every downstream download 404, excluded the source, and degraded
version-pinned detection.  A recorded release that exists, or any
ambiguous probe result, keeps the fail-loud behaviour above.

Reseam bundles (owner decision 2026-12-26): ``.reseam`` is an
accepted patch bundle format (anddea legs build through the
Reseam CLI), so a ``.reseam`` release resolves and dispatches
like any other update.  There is no interim exception and no
silent hold: a newer release with no accepted bundle still
fails detection health exactly as before.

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
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import quote, unquote, urlparse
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
    return normalized.endswith((".mpp", ".rvp", ".reseam")) or (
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


def _recorded_release_withdrawn(source: dict, previous: str) -> bool:
    """True only when the host proves the recorded release is gone.

    The release-by-tag endpoint for the recorded tag must answer
    404.  That is proof of withdrawal only in context: the caller
    reaches here after the same repository successfully resolved a
    bundle release, so the repository itself is reachable and the
    404 is about this tag, not a private/renamed repository.  A
    release that exists (200, draft or not), any other HTTP status,
    and any transport error are ambiguous and return False, keeping
    the fail-loud older-than-recorded failure.
    """
    owner = str(source.get("owner") or "")
    repo = str(source.get("repo") or "")
    if not owner or not repo or not previous:
        return False
    tag = quote(previous, safe="")
    headers = {"User-Agent": "Morphe-AutoBuilds"}
    if source.get("codeberg"):
        url = (
            f"https://codeberg.org/api/v1/repos/{owner}/{repo}"
            f"/releases/tags/{tag}"
        )
    elif source.get("gitlab"):
        project = quote(f"{owner}/{repo}", safe="")
        url = (
            f"https://gitlab.com/api/v4/projects/{project}"
            f"/releases/{tag}"
        )
    else:
        url = (
            f"https://api.github.com/repos/{owner}/{repo}"
            f"/releases/tags/{tag}"
        )
        headers["Accept"] = "application/vnd.github+json"
        token = os.environ.get("GITHUB_TOKEN", "").strip()
        if token:
            headers["Authorization"] = f"Bearer {token}"
    try:
        _urlopen_json(Request(url, headers=headers))
    except HTTPError as error:
        return error.code == 404
    except Exception:
        return False
    return False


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


# Diagnostics from the most recent latest_*_tag call, consumed by
# resolve_source_tag (the check is sequential, one source at a time).
_LAST_RELEASE_DIAGNOSTICS: list[str] = []


def _asset_names(release: dict, host: str) -> list[str]:
    if host == "gitlab":
        assets = release.get("assets", {})
        links = assets.get("links", []) if isinstance(assets, dict) else []
        return [str(link.get("name") or "") for link in links if isinstance(link, dict)]
    return [
        str(asset.get("name") or "")
        for asset in release.get("assets", [])
        if isinstance(asset, dict)
    ]


def _identity_mismatch(host: str, owner: str, repo: str, final_url: str) -> str:
    """Reason string when the API redirected to another owner/repo.

    A renamed/moved repository keeps answering through the redirect,
    so the registered config silently goes stale (and breaks the
    day the old name is reused).  The redirect target is unambiguous
    evidence of the new identity, but re-registering a source is a
    decision: surface it with the exact correction, never guess.
    """
    if not final_url:
        return ""
    path = unquote(urlparse(final_url).path)
    patterns = {
        "github": r"^/repos/([^/]+)/([^/]+)/releases",
        "codeberg": r"^/api/v1/repos/([^/]+)/([^/]+)/releases",
        "gitlab": r"^/api/v4/projects/([^/]+)/releases",
    }
    match = re.match(patterns[host], path)
    if not match:
        return ""
    if host == "gitlab":
        actual = match.group(1)
        if actual.isdigit():
            return ""  # numeric project id: identity not comparable
        actual_owner, _, actual_repo = actual.partition("/")
    else:
        actual_owner, actual_repo = match.group(1), match.group(2)
    if (actual_owner.casefold(), actual_repo.casefold()) == (
        owner.casefold(),
        repo.casefold(),
    ):
        return ""
    return (
        f"registered source {owner}/{repo} redirects to "
        f"{actual_owner}/{actual_repo} on {host}; update "
        "sources/*.json user/repo to the new identity"
    )


_LAST_RELEASE_NOTES: list[str] = []


def _parse_published(value: object) -> datetime | None:
    """Parse an ISO publication timestamp, or None when unusable."""
    text = str(value or "").strip()
    if not text:
        return None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _release_diagnostics(
    releases: list[dict],
    *,
    host: str,
    owner: str,
    repo: str,
    final_url: str,
    published_key: str,
    has_bundle,
    selected_tag: str,
    today=None,
    include_prereleases: bool = True,
) -> list[str]:
    """Mismatch reasons between registered state and upstream reality."""
    global _LAST_RELEASE_NOTES
    _LAST_RELEASE_NOTES = []
    reasons = []
    # Publication time of the selected bundle release, for the
    # pixelboard rule below (2026-12-26 #1757): a non-bundle release
    # published BEFORE the selected bundle release is an old line
    # (v18.0.3 APK-only, 2026-09-17, vs selected 1.4.2, 2026-12-17),
    # not a format change, however high its version number ranks.
    # Fail-closed: when either timestamp is missing/unparseable or
    # they are equal, the release is still reported -- suppression
    # requires positive proof it predates the selected release.
    selected_published = None
    for release in releases:
        if str(release.get("tag_name") or "") == selected_tag:
            selected_published = _parse_published(release.get(published_key))
            break
    mismatch = _identity_mismatch(host, owner, repo, final_url)
    if mismatch:
        reasons.append(mismatch)
    for release in releases:
        if release.get("draft"):
            continue
        # A missing publication timestamp does NOT skip the
        # release: fail-closed, it is reported below unless the
        # pixelboard rule positively proves it predates the
        # selected bundle release (which a missing date cannot).
        if release.get("upcoming_release"):
            continue
        if not include_prereleases and release.get("prerelease"):
            # Opted-out prereleases (beta line targeting another
            # package) are not format changes either.
            continue
        tag = str(release.get("tag_name") or "")
        # Only a plain version tag counts: channel/diagnostic tags
        # (diagnostic-build, integration-*) are separate lines whose
        # non-bundle releases are legitimately ignored.
        if not re.match(r"v?\d", tag, re.IGNORECASE):
            continue
        if has_bundle(release):
            continue
        if selected_tag and _release_order_key(
            tag, release.get(published_key)
        ) <= _release_order_key(selected_tag, ""):
            continue
        candidate_published = _parse_published(release.get(published_key))
        if (
            candidate_published is not None
            and selected_published is not None
            and candidate_published < selected_published
        ):
            continue
        asset_names = _asset_names(release, host)
        names = ", ".join(name for name in asset_names if name)
        reasons.append(
            f"upstream release {tag} is newer than the newest "
            f"patch-bundle release {selected_tag or '(none)'} but "
            "carries no accepted patch bundle asset "
            f"(.mpp/.rvp/.reseam/patch jar); assets: {names or '(none)'}; "
            "asset format or naming changed, detection would "
            "silently stay on the old tag"
        )
        break
    return reasons


def _select_tag(
    releases: list[dict],
    published_key: str,
    has_bundle,
    *,
    include_prereleases: bool = True,
) -> str:
    usable = [
        release
        for release in releases
        if release.get(published_key)
        and not release.get("draft")
        and not release.get("upcoming_release")
        and (include_prereleases or not release.get("prerelease"))
        and has_bundle(release)
    ]
    usable.sort(
        key=lambda release: _release_order_key(
            release.get("tag_name"), release.get(published_key)
        ),
        reverse=True,
    )
    return usable[0]["tag_name"] if usable else ""


def _urlopen_json(request, *, attempts: int = 3, sleep=time.sleep):
    """GET JSON with bounded retry on transient failures (D-07).

    A single-shot request turned a 429/5xx blip into a source-check
    failure for the whole slot.  Only transient statuses (429, 5xx)
    and connection errors retry, with backoff; other HTTP errors
    raise immediately so real misconfiguration stays visible.
    Returns ``(payload, final_url)``.
    """
    last_error = None
    for attempt in range(attempts):
        try:
            with urlopen(request, timeout=30) as response:
                payload = json.load(response)
                final_url = (
                    response.geturl() if hasattr(response, "geturl") else "")
            return payload, final_url
        except HTTPError as error:
            if error.code != 429 and error.code < 500:
                raise
            last_error = error
        except (URLError, TimeoutError, ConnectionError) as error:
            last_error = error
        if attempt < attempts - 1:
            sleep(5 * (attempt + 1))
    raise last_error


def latest_tag(owner: str, repo: str, *, include_prereleases: bool = True) -> str:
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
    final_url = ""
    try:
        releases, final_url = _urlopen_json(request)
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
    global _LAST_RELEASE_DIAGNOSTICS
    tag = _select_tag(
        releases, "published_at", _github_release_has_patch_bundle,
        include_prereleases=include_prereleases,
    )
    _LAST_RELEASE_DIAGNOSTICS = _release_diagnostics(
        releases, host="github", owner=owner, repo=repo,
        final_url=final_url, published_key="published_at",
        has_bundle=_github_release_has_patch_bundle, selected_tag=tag,
        include_prereleases=include_prereleases,
    )
    return tag


def latest_gitlab_tag(owner: str, repo: str, *, include_prereleases: bool = True) -> str:
    project = quote(f"{owner}/{repo}", safe="")
    request = Request(
        f"https://gitlab.com/api/v4/projects/{project}/releases?per_page=100",
        headers={"User-Agent": "Morphe-AutoBuilds"},
    )
    releases, final_url = _urlopen_json(request)
    global _LAST_RELEASE_DIAGNOSTICS
    # GitLab has no prerelease flag; upcoming_release (already
    # excluded in _select_tag/_release_diagnostics) is its analogue.
    tag = _select_tag(
        releases, "released_at", _gitlab_release_has_patch_bundle,
        include_prereleases=include_prereleases,
    )
    _LAST_RELEASE_DIAGNOSTICS = _release_diagnostics(
        releases, host="gitlab", owner=owner, repo=repo,
        final_url=final_url, published_key="released_at",
        has_bundle=_gitlab_release_has_patch_bundle, selected_tag=tag,
        include_prereleases=include_prereleases,
    )
    return tag


def latest_codeberg_tag(owner: str, repo: str, *, include_prereleases: bool = True) -> str:
    # Same selection as the GitLab path: prereleases (dev builds)
    # are included and version order decides, publication time only
    # breaks ties.  Drafts are never published releases.
    request = Request(
        f"https://codeberg.org/api/v1/repos/{owner}/{repo}"
        "/releases?limit=100",
        headers={"User-Agent": "Morphe-AutoBuilds"},
    )
    releases, final_url = _urlopen_json(request)
    global _LAST_RELEASE_DIAGNOSTICS
    tag = _select_tag(
        releases, "published_at", _codeberg_release_has_patch_bundle,
        include_prereleases=include_prereleases,
    )
    _LAST_RELEASE_DIAGNOSTICS = _release_diagnostics(
        releases, host="codeberg", owner=owner, repo=repo,
        final_url=final_url, published_key="published_at",
        has_bundle=_codeberg_release_has_patch_bundle, selected_tag=tag,
        include_prereleases=include_prereleases,
    )
    return tag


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
            # Default True preserves the historical behaviour for
            # every source that does not opt out explicitly.
            "include_prereleases": patch.get("include_prereleases", True) is not False,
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


# Mismatch reasons from the most recent resolve_source_tag call,
# consumed by _run as named health failures.
_LAST_SOURCE_DIAGNOSTICS: list[str] = []
_LAST_SOURCE_NOTES: list[str] = []


def resolve_source_tag(source: dict) -> str:
    global _LAST_SOURCE_DIAGNOSTICS, _LAST_RELEASE_DIAGNOSTICS
    global _LAST_SOURCE_NOTES, _LAST_RELEASE_NOTES
    _LAST_RELEASE_DIAGNOSTICS = []
    _LAST_RELEASE_NOTES = []
    _LAST_SOURCE_NOTES = []
    if source["ref"] != "latest":
        # Explicit config pin: automatic detection is disabled by
        # decision, so upstream drift is not a mismatch.
        _LAST_SOURCE_DIAGNOSTICS = []
        return _cap_to_manifest_pin(source, source["ref"])
    include_prereleases = source.get("include_prereleases", True) is not False
    if source.get("codeberg"):
        tag = latest_codeberg_tag(
            source["owner"], source["repo"],
            include_prereleases=include_prereleases,
        )
    elif source["gitlab"]:
        tag = latest_gitlab_tag(
            source["owner"], source["repo"],
            include_prereleases=include_prereleases,
        )
    else:
        tag = latest_tag(
            source["owner"], source["repo"],
            include_prereleases=include_prereleases,
        )
    diagnostics = list(_LAST_RELEASE_DIAGNOSTICS)
    _LAST_SOURCE_NOTES = list(_LAST_RELEASE_NOTES)
    capped = _cap_to_manifest_pin(source, tag)
    if capped != tag:
        # Pin auto-tracking runs before this check in the same job
        # and checks out latest main, so a pin still behind (or
        # ahead of) upstream means auto-follow could not verify
        # the new release.  Holding silently hid exactly that
        # (gin-patches, #1709); surface it as a health failure.
        diagnostics.append(
            f"upstream tag {tag} does not match the verified "
            f"tools-manifest pin {capped}; pin auto-follow did not "
            "move the pin, so this source is held at the pin"
        )
    _LAST_SOURCE_DIAGNOSTICS = diagnostics
    return capped


# Set once the dispatch/health outputs have been written, so the
# crash handler in main() never writes a second, contradictory set.
_OUTPUTS_WRITTEN = False


def _run() -> int:
    global _OUTPUTS_WRITTEN, _LAST_SOURCE_DIAGNOSTICS, _LAST_SOURCE_NOTES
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

    # Duplicate registered names would silently overwrite each
    # other in source_tags/state; that is a config mismatch.
    seen_names: set[str] = set()
    for source_spec in sources:
        if source_spec["name"] in seen_names:
            failures.append({
                "source": source_spec["name"],
                "reason": (
                    "duplicate registered source name "
                    f"{source_spec['name']!r} in sources/*.json; "
                    "registrations overwrite each other in state"
                ),
            })
        seen_names.add(source_spec["name"])

    updated_sources: list[str] = []
    health_notes: list[dict] = []
    source_tags: dict[str, str] = {}
    timings: list[tuple[str, float]] = []
    check_started = time.monotonic()
    for source_spec in sources:
        source = source_spec["name"]
        source_started = time.monotonic()
        _LAST_SOURCE_DIAGNOSTICS = []
        try:
            current = resolve_source_tag(source_spec)
        except Exception as error:
            timings.append((source, time.monotonic() - source_started))
            print(f"ERROR: {source}: could not fetch release: {error}")
            failures.append({
                "source": source,
                "reason": f"could not fetch release: {error}",
            })
            continue
        timings.append((source, time.monotonic() - source_started))
        for reason in _LAST_SOURCE_DIAGNOSTICS:
            print(f"ERROR: {source}: {reason}")
            failures.append({"source": source, "reason": reason})
        for note in _LAST_SOURCE_NOTES:
            print(f"INFO: {source}: {note}")
            health_notes.append({"source": source, "note": note})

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
            if _recorded_release_withdrawn(source_spec, previous):
                # Proven withdrawal (2026-12-29 #1784/#1787): the
                # recorded release is gone (host 404) and the
                # resolved tag carries a patch bundle, so adopt it
                # as an update: the rebuild proves it, and the
                # persist guard re-proves the withdrawal before
                # rewinding the record.  A health note, not a
                # failure -- nothing is broken once the dead tag
                # stops being handed downstream.
                source_tags[source] = current
                updated_sources.append(source)
                note = (
                    f"recorded release {previous} was withdrawn "
                    f"upstream (release lookup returned 404); "
                    f"adopting resolved tag {current} as an update"
                )
                print(f"UPDATED: {source}: {previous} -> {current} ({note})")
                health_notes.append({"source": source, "note": note})
            else:
                # PDCA P-37: a resolved tag older than the recorded
                # one (old-line hotfix, channel/test tag stuck,
                # ordering mismatch, or a withdrawal that could not
                # be proven) is not an update.  Marking it UPDATED
                # rebuilt the source every cycle while the persist
                # guard refused to rewind the record.  The recorded
                # tag still goes into source_tags (reaudit-2 M-2):
                # omitting the source made downstream resolution
                # re-resolve it and revive the old bundle in any
                # build dispatched for other reasons.
                source_tags[source] = previous
                # Not an update, but not silent either (2026-12-25):
                # every such cycle used to pass green while the
                # source never updated again.
                reason = (
                    f"resolved tag {current} is older than recorded "
                    f"{previous}; recorded release may be withdrawn or "
                    "renamed, or a channel/test tag is stuck in state; "
                    "not treating as an update"
                )
                print(f"ERROR: {source}: {reason}")
                failures.append({"source": source, "reason": reason})
        elif current != previous:
            source_tags[source] = current
            updated_sources.append(source)
            print(f"UPDATED: {source}: {previous or '(untracked)'} -> {current}")
        else:
            source_tags[source] = current
            print(f"UNCHANGED: {source}: {current}")

    # Efficiency audit 2027-01-02: Check Upstream averaged 10.5 min
    # with no breakdown.  Per-source resolve timing (API round trips
    # + retry sleeps inside resolve) names where the minutes go, so
    # the next cut targets round trips, not guesses.
    total_seconds = time.monotonic() - check_started
    slowest = sorted(timings, key=lambda item: item[1], reverse=True)[:10]
    print(
        f"TIMING: check-upstream total {total_seconds:.1f}s across "
        f"{len(timings)} source(s); slowest: "
        + ", ".join(f"{name} {secs:.1f}s" for name, secs in slowest)
    )
    summary_file = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_file:
        try:
            with open(summary_file, "a", encoding="utf-8") as handle:
                handle.write(
                    "## Check Upstream timing\n\n"
                    f"Total {total_seconds:.1f}s across {len(timings)} "
                    "source(s). Slowest:\n\n"
                    + "\n".join(
                        f"- {name}: {secs:.1f}s" for name, secs in slowest
                    )
                    + "\n"
                )
        except OSError:
            pass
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
        f"source_health_notes={json.dumps(health_notes, separators=(',', ':'))}",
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

    _write_health_summary(failures, len(sources), health_notes)
    if not health_ok:
        print(
            "::error::Patch source check failed for: "
            + ", ".join(failed_sources)
            + ". Detected updates were still written to the outputs; "
            "the caller must dispatch them, then report this failure."
        )
    return 0 if health_ok else 1


def _write_health_summary(failures: list[dict], checked: int, notes: list[dict] | None = None) -> None:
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
    if notes:
        report += ["", "Recorded interim exceptions (not failures):", ""]
        report += [
            f"- **{note['source']}**: {note['note']}" for note in notes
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
        "source_health_notes=[]",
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
