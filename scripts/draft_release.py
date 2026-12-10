"""Transfer build outputs through a per-run DRAFT release instead of artifacts.

GitHub Actions artifact storage has a hard quota, and large APK artifacts
across many runs filled it: probe run 48194937058 failed at
"Upload Download Result" with "Artifact storage quota has been hit" even
though the payload was a tiny text file.  Release assets do NOT count
toward the artifact storage quota, so each full-mode run now creates one
draft release for its (minute-granular, timestamped) tag and uses it as
the transfer hub:

- an early ``ensure-draft`` job creates the draft (idempotent, race safe);
- build jobs upload finished APKs plus small per-job payloads (build /
  download status, VirusTotal chunks, shared base-APK inputs) as assets;
- downstream jobs collect the assets back into the exact directory layout
  the old artifact downloads produced;
- the finalization step deletes the transfer-only assets and publishes
  the draft;
- a failed or cancelled run leaves its draft behind, so every full run
  sweeps other runs' leftover timestamp-tagged drafts early
  (``cleanup-stale``); published releases and the cache drafts are
  never touched, and a cleanup failure never fails the build.

Transfer asset names use ``ci-transfer-<kind>--<app>--<source>--<file>``.
App/source slugs and payload file names never contain a double hyphen
(verified against my-patch-config.json), so the name parses unambiguously.
Final APK assets keep their plain file names: they are the assets the
published release is supposed to carry.

Uploads stage a copy under the exact transfer name: `gh release upload
<tag> <file>#<name>` does NOT rename the asset (the `#...` part becomes
the asset's LABEL; the NAME stays the local file's basename).  Run #9
uploaded every transfer asset under its plain basename that way, so
collect silently skipped them all and the release failed at the
VirusTotal cache export.  Never reintroduce the `#` form here.

A published release is never touched: if a release with the tag already
exists and is not a draft, every operation here fails loudly instead of
overwriting it (the tag-collision lesson from create_release.py).
"""

from __future__ import annotations

import argparse
import json
import os
import random
import re
import shutil
import subprocess
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone
from pathlib import Path

TRANSFER_PREFIX = "ci-transfer-"
SEPARATOR = "--"
UPLOAD_ATTEMPTS = 5

# Cross-check policy for list_asset_names (AO2-X-06): how many times
# the paginated endpoint is retried, and the size at which the
# single-fetch `gh release view` listing may be truncated (GraphQL
# first:100) so a failed cross-check must fail closed.
ASSET_LIST_ATTEMPTS = 3
VIEW_ASSET_LIMIT = 100

# Ownership binding for the per-run transfer draft (C4-08/C3-15):
# ensure_draft stamps the creating run's id into the draft body, and
# a later run that generates the same minute-granular tag refuses to
# adopt a draft stamped with a different run id instead of silently
# inheriting the dead run's assets.  Since the stamp shipped, every
# workflow-created draft carries one; audit B-06 therefore refuses
# UNSTAMPED drafts too whenever a run owner is asserted (drafts made
# outside the workflow are not transfer hubs).
DRAFT_OWNER_MARKER = "Morphe-Run-Id:"

# Payload kinds carried as transfer assets.
KIND_BUILD_STATUS = "build-status"
KIND_DOWNLOAD_STATUS = "download-status"
KIND_VT_REPORT = "vt-report"
KIND_BASE_INPUT = "base-input"
KIND_BASE_MANIFEST = "base-manifest"
KIND_APK_SOURCES = "apk-sources"
KIND_PROVIDER_OUTCOMES = "provider-outcomes"


def run(command: list[str], *, check: bool = True, timeout: float = 300) -> subprocess.CompletedProcess[str]:
    # Bounded (E7-L2): a stalled `gh` call must not burn the whole
    # 300-minute create-release job. 300s is far above any healthy
    # `gh` call (API round-trips and small asset transfers); callers
    # that move large assets can pass a larger timeout.
    return subprocess.run(command, check=check, text=True, capture_output=True, timeout=timeout)


def github_asset_name(name: str) -> str:
    """The name GitHub stores for an uploaded asset with this file name.

    This is the SINGLE canonical stored-name rule (AO2-X-03); the
    copies that used to live in prepare_release_assets.py and
    check_release_assets.py were deleted and both import this one.
    Three name spaces, never conflated:

    1. Local filename (creation, src side): ``+`` -> ``-``.
    2. GitHub stored name (comparison, this function): ``+`` is
       PRESERVED — ``re.sub(r"[^A-Za-z0-9._+-]", ".", name)``.  The
       repo's own published catalog proves it: the stored name keeps
       ``+`` and only its URL form shows ``%2B``.
    3. URL form (download links only): percent-encode with
       ``urllib.parse.quote(name, safe="")`` (``+`` -> ``%2B``), never
       stored back into the comparison form.

    Characters outside ``[A-Za-z0-9._+-]`` become dots: a locally
    produced ``...-v351.11 - Stable.apk`` is stored — and listed, and
    downloaded — as ``...-v351.11.-.Stable.apk``.  Any comparison
    between a recorded local output name and an asset name from the
    release must go through this form: run #12's Discord APK was
    restored as "unattributed" and then dropped from the release
    because the recorded name still had its spaces.  ``"a b.apk"``
    and ``"a+b.apk"`` are DISTINCT stored names (``"a.b.apk"`` vs
    ``"a+b.apk"``) — they do not collide.
    """
    return re.sub(r"[^A-Za-z0-9._+-]", ".", name)


def transfer_asset_name(kind: str, app: str, source: str, filename: str) -> str:
    return f"{TRANSFER_PREFIX}{kind}{SEPARATOR}{app}{SEPARATOR}{source}{SEPARATOR}{filename}"


def parse_transfer_asset_name(name: str) -> tuple[str, str, str, str] | None:
    """Return (kind, app, source, filename) for a transfer asset name."""
    if not name.startswith(TRANSFER_PREFIX):
        return None
    parts = name[len(TRANSFER_PREFIX):].split(SEPARATOR)
    if len(parts) != 4:
        return None
    kind, app, source, filename = parts
    if not kind or not app or not source or not filename:
        return None
    return kind, app, source, filename


def is_transfer_asset(name: str) -> bool:
    return parse_transfer_asset_name(name) is not None


class ReleaseInfoError(RuntimeError):
    """A release lookup failed for a reason other than "not found"."""


def release_info(tag: str, repository: str) -> dict | None:
    """Return the gh JSON view of a release, or None when it does not exist.

    Only a genuine "release not found" maps to None.  Any other gh
    failure (auth, rate limit, network) raises ReleaseInfoError
    (RC-A A1-F02): converting those to None made callers act on the
    false premise "the release does not exist" — collect restored
    nothing and exited 0, and failure reporting silently processed
    zero apps while the step stayed green.
    """
    result = run(
        [
            "gh", "release", "view", tag,
            "--repo", repository,
            "--json", "isDraft,tagName,assets",
        ],
        check=False,
    )
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip()
        if "not found" in detail.lower():
            return None
        raise ReleaseInfoError(
            f"Could not read release {tag} in {repository}: {detail}"
        )
    return json.loads(result.stdout)


def _release_id(tag: str, repository: str) -> str:
    """The numeric REST id of a release, resolved from its tag."""
    id_result = run(
        [
            "gh", "api", f"repos/{repository}/releases/tags/{tag}",
            "--jq", ".id",
        ],
        check=False,
    )
    release_id = (id_result.stdout or "").strip()
    if id_result.returncode != 0 or not release_id.isdigit():
        raise ReleaseInfoError(
            f"Could not resolve the numeric id of release {tag} in "
            f"{repository}: {(id_result.stderr or '').strip()}"
        )
    return release_id


def _paginated_asset_names(tag: str, repository: str) -> list[str]:
    """Every asset name on the release, via the paginated REST endpoint.

    ``gh release view`` fetches the release in a single REST call and
    never paginates the embedded assets array, so its listing is an
    unverified completeness premise for drafts holding several
    hundred assets (RC-A A1-F01).  The dedicated assets endpoint is
    paginated; walking it is the cross-check.
    """
    release_id = _release_id(tag, repository)
    result = run(
        [
            "gh", "api", "--paginate",
            f"repos/{repository}/releases/{release_id}/assets?per_page=100",
            "--jq", ".[].name",
        ],
        check=False,
    )
    if result.returncode != 0:
        raise ReleaseInfoError(
            f"Could not list assets of release {tag} in {repository}: "
            f"{(result.stderr or '').strip()}"
        )
    return [
        line.strip() for line in result.stdout.splitlines() if line.strip()
    ]


def _paginated_asset_records(tag: str, repository: str) -> list[tuple[str, str]]:
    """(name, digest) for every asset, via the paginated REST endpoint.

    The REST asset objects carry the server-side ``sha256:`` digest
    of the stored bytes; the ``gh release view`` asset objects do not
    expose a digest at all.  The publish gate needs these digests to
    prove an uploaded integrity asset was not corrupted in transit
    (C4-12).  Assets predating the digest field report an empty
    digest, which callers treat as "unverifiable", never as a match.
    """
    release_id = _release_id(tag, repository)
    result = run(
        [
            "gh", "api", "--paginate",
            f"repos/{repository}/releases/{release_id}/assets?per_page=100",
            "--jq", '.[] | [.name, (.digest // "")] | @tsv',
        ],
        check=False,
    )
    if result.returncode != 0:
        raise ReleaseInfoError(
            f"Could not list asset digests of release {tag} in "
            f"{repository}: {(result.stderr or '').strip()}"
        )
    records: list[tuple[str, str]] = []
    for line in result.stdout.splitlines():
        if not line.strip():
            continue
        name, _, digest = line.partition("\t")
        records.append((name.strip(), digest.strip()))
    return records


def _paginated_asset_sizes(tag: str, repository: str) -> list[tuple[str, int]]:
    """(name, size in bytes) for every asset, via the REST endpoint.

    Size accounting for the stale-draft sweep (W2-26): until now the
    sweep deleted forensic drafts without recording how much it
    reclaimed, and nothing anywhere totalled draft storage.
    """
    release_id = _release_id(tag, repository)
    result = run(
        [
            "gh", "api", "--paginate",
            f"repos/{repository}/releases/{release_id}/assets?per_page=100",
            "--jq", '.[] | [.name, (.size // 0)] | @tsv',
        ],
        check=False,
    )
    if result.returncode != 0:
        raise ReleaseInfoError(
            f"Could not list asset sizes of release {tag} in "
            f"{repository}: {(result.stderr or '').strip()}"
        )
    records: list[tuple[str, int]] = []
    for line in result.stdout.splitlines():
        if not line.strip():
            continue
        name, _, size = line.partition("\t")
        try:
            records.append((name.strip(), int(size.strip() or 0)))
        except ValueError:
            records.append((name.strip(), 0))
    return records


def _draft_body(tag: str, repository: str) -> str:
    """The release body text (where ensure_draft stamps ownership)."""
    result = run(
        [
            "gh", "api", f"repos/{repository}/releases/tags/{tag}",
            "--jq", ".body // \"\"",
        ],
        check=False,
    )
    if result.returncode != 0:
        raise ReleaseInfoError(
            f"Could not read the body of release {tag} in "
            f"{repository}: {(result.stderr or '').strip()}"
        )
    return result.stdout or ""


def _draft_owner(tag: str, repository: str) -> str | None:
    """The run id stamped into the draft body, or None when unstamped."""
    for line in _draft_body(tag, repository).splitlines():
        line = line.strip()
        if line.startswith(DRAFT_OWNER_MARKER):
            return line[len(DRAFT_OWNER_MARKER):].strip() or None
    return None


def ensure_draft(
    tag: str, repository: str, *, title: str, run_owner: str = ""
) -> dict:
    """Create the per-run draft release, reusing an existing draft.

    Race safe: parallel callers may both observe "no release" and both try
    to create; the loser re-reads and reuses the winner's draft.  A
    published release with this tag is a hard error, never overwritten.

    Ownership (C4-08/C3-15): tags are minute-granular wall-clock, so a
    run dispatched in the same minute as a fast-failed run generates
    the SAME tag.  When ``run_owner`` is given, the creating run
    stamps it into the draft body, and reuse is refused when the
    existing draft carries a DIFFERENT run's stamp — adopting it
    would mix the dead run's APKs, build results and VT chunks into
    this run's release, self-consistently and undetectably.  An
    unstamped draft is refused as well (audit B-06): every draft the
    workflow creates is stamped, so an unstamped one was created
    outside the run discipline and is not adopted as a transfer hub.
    """
    for _ in range(3):
        info = release_info(tag, repository)
        if info is not None:
            if not info.get("isDraft"):
                raise RuntimeError(
                    f"Release {tag} already exists and is published; "
                    "refusing to reuse or overwrite it. Re-run the workflow "
                    "so a fresh tag is generated."
                )
            if run_owner:
                owner = _draft_owner(tag, repository)
                if owner is None:
                    raise RuntimeError(
                        f"Draft release {tag} carries no "
                        f"{DRAFT_OWNER_MARKER} stamp; refusing to "
                        "adopt an unstamped draft as this run's "
                        "transfer hub."
                    )
                if owner != run_owner:
                    raise RuntimeError(
                        f"Draft release {tag} belongs to run {owner}, "
                        f"not to this run ({run_owner}); refusing to "
                        "adopt another run's transfer hub, whose assets "
                        "would mix into this run's release. The stale "
                        "draft sweep removes the leftover once it is "
                        f"{MIN_STALE_DRAFT_AGE.days} day(s) old."
                    )
            return info
        notes = (
            "Build in progress. Assets are uploaded here during the "
            "run; transfer-only assets are removed before publishing."
        )
        if run_owner:
            notes += f"\n\n{DRAFT_OWNER_MARKER} {run_owner}"
        # A7-10: bind the tag to the commit that produced the shipped
        # tree.  Without --target the tag points at whatever the
        # default branch HEAD happens to be at creation time, which
        # need not be the tree the artifacts were built from.  When no
        # GITHUB_SHA is available (local operator use) the old
        # behaviour is kept and logged.
        target = os.getenv("GITHUB_SHA", "").strip()
        create_command = [
            "gh", "release", "create", tag,
            "--repo", repository,
            "--draft",
            "--title", title,
            "--notes", notes,
        ]
        if target:
            create_command += ["--target", target]
        else:
            print(
                "::warning::No GITHUB_SHA set; draft release "
                f"{tag} is not bound to a build commit"
            )
        created = run(create_command, check=False)
        if created.returncode == 0:
            info = release_info(tag, repository)
            if info is not None:
                return info
        # Lost a creation race (or a transient error): loop and re-read.
        time.sleep(2)
    raise RuntimeError(f"Could not create or reuse draft release {tag}")


def _upload_file(tag: str, repository: str, path: Path) -> None:
    """Run one `gh release upload`, retrying transient failures."""
    last_error: subprocess.CompletedProcess[str] | None = None
    for attempt in range(1, UPLOAD_ATTEMPTS + 1):
        result = run(
            [
                "gh", "release", "upload", tag, str(path),
                "--repo", repository,
                "--clobber",
            ],
            check=False,
        )
        if result.returncode == 0:
            return
        last_error = result
        if attempt < UPLOAD_ATTEMPTS:
            # Exponential backoff with jitter: with ~94 matrix jobs
            # uploading transfer assets to one draft release, transient
            # (secondary) rate limits clear in tens of seconds, so the
            # old ~15 s linear window was the weakest link (HQ-2).
            time.sleep(min(60, 5 * 2 ** attempt) + random.uniform(0, 5))
    detail = (last_error.stderr or last_error.stdout or "").strip() if last_error else ""
    raise RuntimeError(f"Failed to upload release asset {path.name} to {tag}: {detail}")


def upload_asset(tag: str, repository: str, path: Path, *, asset_name: str | None = None) -> None:
    """Upload one file as a release asset, retrying transient failures.

    ``--clobber`` makes job retries idempotent: re-uploading the same
    asset name replaces the previous copy instead of failing.

    NOTE: `gh release upload <tag> <file>#<name>` does NOT rename the
    asset.  The `#...` part becomes the asset's LABEL; the asset's NAME
    stays the local file's basename (cli/cli
    pkg/cmd/release/shared/upload.go: AssetsFromArgs sets Name to the
    file's basename and Label to the `#` part, and uploadAsset sends
    `?name=<basename>&label=<label>`).  Run #9 proved it: every
    ci-transfer-* upload landed under its plain basename, so collect
    (which matches on names) silently skipped them all and the release
    failed at the VirusTotal cache export.  When a different asset name
    is wanted, stage a copy under exactly that name and upload the copy.
    """
    name = asset_name or path.name
    if name == path.name:
        _upload_file(tag, repository, path)
        return
    with tempfile.TemporaryDirectory(prefix="morphe-upload-") as tmp:
        staged = Path(tmp) / name
        shutil.copyfile(path, staged)
        _upload_file(tag, repository, staged)


def _delete_retry_delay(error: subprocess.CalledProcessError | None) -> float:
    """Backoff before retrying a failed delete (W2-40).

    A plain transient failure waits the historical 5 s.  A failure
    whose output names a rate limit — GitHub's secondary limit is the
    binding constraint on the publish-time delete burst — waits far
    longer, honouring an explicit ``Retry-After`` value when gh
    surfaces one, so the retry does not immediately re-trip the limit.
    """
    detail = ""
    if error is not None:
        detail = ((error.stderr or "") or (error.stdout or "")).lower()
    match = re.search(r"retry[-\s]?after[:\s]+(\d+)", detail)
    if match:
        return min(300.0, max(5.0, float(match.group(1))))
    if "rate limit" in detail or "abuse" in detail or "too many requests" in detail:
        return 60.0 + random.uniform(0, 5)
    return 5.0


def delete_asset(tag: str, repository: str, asset_name: str) -> None:
    """Delete one asset from the release, by name.

    NOTE: do NOT delete via ``gh api DELETE
    repos/.../releases/assets/<id>`` with the id from
    ``gh release view --json assets``.  That listing is GraphQL-backed,
    so its ``id`` is the asset's GraphQL node id (``RA_kwDO...``), while
    the REST endpoint expects the numeric REST asset id.  Run #10 died
    exactly there: ``gh api ... DELETE .../assets/RA_kwDOWJwcQM4y2qz3``
    exited 1, so the pre-publish transfer cleanup failed and the
    release stayed a draft.  ``gh release delete-asset`` does the
    lookup itself and deletes by name, so no id shape is involved.
    One retry on a transient failure (rate-limit-aware backoff,
    W2-40); a persistent failure raises naming the asset, so the run
    stops before publishing with transfer assets still attached.
    """
    last_error: subprocess.CalledProcessError | None = None
    for attempt in range(1, 3):
        try:
            run(
                [
                    "gh", "release", "delete-asset", tag, asset_name,
                    "--repo", repository,
                    "--yes",
                ]
            )
            return
        except subprocess.CalledProcessError as exc:
            last_error = exc
            if attempt < 2:
                time.sleep(_delete_retry_delay(exc))
    detail = ""
    if last_error is not None:
        detail = ((last_error.stderr or "") or (last_error.stdout or "")).strip()
    raise RuntimeError(
        f"Failed to delete asset {asset_name} from release {tag}"
        + (f": {detail}" if detail else "")
    )


# Publish-time deletion pacing (W2-40 / C7-04): finalization deletes
# ~730 transfer + withheld assets.  Issued as a tight serial burst
# they alone approach GitHub's secondary rate budget (~900 points/min
# on one endpoint); issued fully parallel they would blow through it.
# Deletions therefore run with a few workers but a shared pacer spaces
# the START of every call, and chunk pauses keep the sustained rate
# well under the budget while still finishing in minutes.
DELETE_ASSETS_WORKERS = 3
DELETE_ASSETS_MIN_INTERVAL = 0.6
DELETE_ASSETS_CHUNK_SIZE = 50
DELETE_ASSETS_CHUNK_PAUSE = 2.0


class _StartPacer:
    """Thread-safe spacing of call start times across workers."""

    def __init__(self, min_interval: float) -> None:
        self._min_interval = min_interval
        self._lock = threading.Lock()
        self._next_start = 0.0

    def wait(self) -> None:
        with self._lock:
            now = time.monotonic()
            start = max(now, self._next_start)
            self._next_start = start + self._min_interval
            delay = start - now
        if delay > 0:
            time.sleep(delay)


def delete_assets(
    tag: str,
    repository: str,
    names: list[str],
    *,
    workers: int = DELETE_ASSETS_WORKERS,
    min_interval: float = DELETE_ASSETS_MIN_INTERVAL,
    chunk_size: int = DELETE_ASSETS_CHUNK_SIZE,
    chunk_pause: float = DELETE_ASSETS_CHUNK_PAUSE,
) -> list[str]:
    """Delete many assets with a bounded, paced burst (W2-40).

    Unlike a serial loop that stops at the first failure, every name
    is attempted; if any deletion ultimately fails, a RuntimeError
    naming the failed assets is raised at the end — callers invoke
    this before publishing, so the fail-before-publish contract of
    ``delete_asset`` is preserved.  Returns the deleted names.
    """
    unique = sorted(set(names))
    if not unique:
        return []
    pacer = _StartPacer(min_interval)
    failures: dict[str, Exception] = {}

    def _delete_one(name: str) -> None:
        pacer.wait()
        time.sleep(random.uniform(0, 0.25))
        delete_asset(tag, repository, name)

    for offset in range(0, len(unique), chunk_size):
        chunk = unique[offset:offset + chunk_size]
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = {pool.submit(_delete_one, name): name for name in chunk}
            for future in as_completed(futures):
                try:
                    future.result()
                except Exception as exc:  # noqa: BLE001 - aggregated below
                    failures[futures[future]] = exc
        print(
            f"Deleted {min(offset + chunk_size, len(unique)) - len(failures)}"
            f"/{len(unique)} asset(s) from release {tag} so far."
        )
        if offset + chunk_size < len(unique) and chunk_pause > 0:
            time.sleep(chunk_pause + random.uniform(0, 1))
    if failures:
        sample = ", ".join(sorted(failures)[:5])
        raise RuntimeError(
            f"Failed to delete {len(failures)} asset(s) from release "
            f"{tag}: {sample}"
            + (" ..." if len(failures) > 5 else "")
        )
    return unique


def list_asset_names(tag: str, repository: str) -> list[str]:
    """Asset names on the release; [] only when it does not exist.

    The single-fetch ``gh release view`` listing is cross-checked
    against the paginated assets endpoint (RC-A A1-F01): a mismatch
    raises instead of letting an unlisted asset — a transfer payload
    collect would never restore, or a VT-withheld APK the publish
    check would never see — pass silently.

    The cross-check is retried (AO2-X-06): a transient API failure
    must not decide the outcome.  Only after all
    ``ASSET_LIST_ATTEMPTS`` fail does the function degrade, and then
    it fails closed when truncation is possible: ``gh release view``
    returns at most ``VIEW_ASSET_LIMIT`` assets (GraphQL first:100),
    so a view listing of that size may be truncated and is refused;
    below the limit the view is complete by construction, so the view
    listing is used with a warning.

    When the paginated listing succeeds, IT is authoritative — with
    one consistency requirement (C4-01): below ``VIEW_ASSET_LIMIT``
    the view is complete by construction, so any disagreement with
    the paginated listing is a genuine inconsistency and raises.  At
    or above the limit the view is truncated BY DESIGN, so demanding
    equality made every full-scale build fail finalization; instead
    the check requires that everything the view reports really exists
    in the paginated listing (a view name missing there is a genuine
    inconsistency and still raises), and the paginated listing is
    returned.
    """
    info = release_info(tag, repository)
    if info is None:
        return []
    view_names = [
        str(asset.get("name") or "") for asset in info.get("assets") or []
    ]
    paginated: list[str] | None = None
    last_error: ReleaseInfoError | None = None
    for attempt in range(1, ASSET_LIST_ATTEMPTS + 1):
        try:
            paginated = _paginated_asset_names(tag, repository)
            break
        except ReleaseInfoError as error:
            last_error = error
            if attempt < ASSET_LIST_ATTEMPTS:
                time.sleep(5 * attempt)
    if paginated is None:
        if len(view_names) >= VIEW_ASSET_LIMIT:
            raise ReleaseInfoError(
                f"Asset-listing cross-check unavailable for {tag} "
                f"({last_error}) and gh release view reports "
                f"{len(view_names)} asset(s), at the "
                f"{VIEW_ASSET_LIMIT}-asset limit where the view may be "
                "truncated. Refusing to act on a possibly incomplete "
                "listing."
            )
        print(
            f"::warning::Asset-listing cross-check unavailable for "
            f"{tag}: {last_error}. Using the gh release view listing.",
            flush=True,
        )
        return view_names
    if sorted(paginated) != sorted(view_names):
        if len(view_names) >= VIEW_ASSET_LIMIT:
            # The view listing hit its GraphQL cap and was truncated;
            # equality with the paginated listing is impossible by
            # construction (C4-01).  The paginated listing is
            # authoritative provided everything the (truncated) view
            # did report genuinely exists in it.
            phantom = sorted(set(view_names) - set(paginated))
            if not phantom:
                return paginated
            raise ReleaseInfoError(
                f"Asset listing of release {tag} is inconsistent: "
                f"gh release view reports {len(phantom)} asset(s) "
                f"the paginated endpoint does not ({', '.join(phantom)}). "
                "Refusing to act on a possibly incomplete listing."
            )
        raise ReleaseInfoError(
            f"Asset listing of release {tag} is inconsistent: the "
            f"paginated endpoint reports {len(paginated)} asset(s) "
            f"but gh release view reports {len(view_names)}. Refusing "
            "to act on a possibly incomplete listing."
        )
    return paginated


def list_asset_records(
    tag: str, repository: str
) -> list[tuple[str, str | None]]:
    """(name, ``sha256:`` digest or None) for every asset on the release.

    Names come from ``list_asset_names`` — cross-checked and
    authoritative — and digests from the paginated REST endpoint,
    retried like the cross-check.  A persistent digest-listing
    failure raises instead of degrading: the publish gate uses these
    digests to verify integrity assets, and an unverifiable asset
    must fail closed, never pass on a missing value (C4-12).  An
    asset whose stored record carries no digest maps to None, which
    callers likewise treat as unverifiable.
    """
    names = list_asset_names(tag, repository)
    if not names:
        return []
    digests: dict[str, str] = {}
    last_error: ReleaseInfoError | None = None
    for attempt in range(1, ASSET_LIST_ATTEMPTS + 1):
        try:
            digests = dict(_paginated_asset_records(tag, repository))
            break
        except ReleaseInfoError as error:
            last_error = error
            if attempt < ASSET_LIST_ATTEMPTS:
                time.sleep(5 * attempt)
    else:
        raise ReleaseInfoError(
            f"Could not fetch asset digests for release {tag} "
            f"({last_error}); refusing to treat its assets as verified."
        )
    return [(name, digests.get(name) or None) for name in names]


def download_asset(tag: str, repository: str, asset_name: str, destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    result = run(
        [
            "gh", "release", "download", tag,
            "--repo", repository,
            "--pattern", asset_name,
            "--dir", str(destination.parent),
            "--clobber",
        ],
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(
            f"Failed to download asset {asset_name} from {tag}: "
            + (result.stderr or result.stdout or "").strip()
        )
    downloaded = destination.parent / asset_name
    if downloaded != destination and downloaded.is_file():
        downloaded.replace(destination)
    if not destination.is_file():
        # `gh release download` exits non-zero when nothing matches, but
        # a zero exit with no file on disk must not slip through: run #9
        # showed that a silent empty restore fails the run far downstream
        # with a misleading error.
        raise RuntimeError(
            f"Downloaded asset {asset_name} from release {tag} but no file "
            f"appeared at {destination}"
        )


LAYOUTS: dict[str, dict[str, str]] = {
    # Layout used by build.yml jobs (identical to the old artifact layout).
    "build": {
        "apks": "all-apks",
        "build-results": "build-results",
        "download-results": "download-results",
        "vt-chunks": "vt-chunks",
        "base-inputs": "base-input-artifacts",
        "base-manifests": "base-manifest-artifacts",
        "provider-outcomes": "provider-outcomes",
    },
    # Layout used by operations.yml rebuild-release-details, whose
    # generator reads details-input/{build,download,base}.
    "details": {
        "build-results": "details-input/build",
        "download-results": "details-input/download",
        "base-inputs": "details-input/base",
    },
}

GROUPS = (
    "apks",
    "build-results",
    "download-results",
    "vt-chunks",
    "base-inputs",
    "base-manifests",
    "provider-outcomes",
)

# E4-01: the details layout's only consumer of the base inputs is
# generate_release_details._load_origins, which reads origin.json
# (apk-sources.json arrives via a different transfer kind).  The
# base-input payload also carries the base APK bytes themselves —
# restoring them for a details rebuild downloads gigabytes to read
# two small JSON files, the W2-41 pattern in a second location.
# In the details layout, collect therefore restores only these
# filenames from base-input assets.
DETAILS_BASE_INPUT_FILES = frozenset({"origin.json", "manifest.json"})


def collect_assets(
    tag: str,
    repository: str,
    root: Path,
    *,
    only: set[str] | None = None,
    layout: str = "build",
    pair: tuple[str, str] | None = None,
) -> dict[str, list[Path]]:
    """Download transfer + APK assets into a legacy artifact layout.

    ``only`` restricts which groups are fetched (default: all), so a
    reporting job does not download hundreds of MB of APKs just to read
    status files.  In the build layout, status files are additionally
    merged into ``failure-results/`` (the old ``*-status-*`` merged
    download) and base inputs are mirrored into ``base-apk-inputs/``
    (the persist job's second download location).  The base-manifests
    group (W2-41) carries only each leg's ``manifest.json`` and mirrors
    into the same ``base-apk-inputs/`` location, so consumers that
    need manifests only (the VT gate, the persist snapshot) never
    download the base APKs themselves.  In the details
    layout, the consolidated ``virustotal_base_results.json`` asset is
    fetched to ``root`` as well.

    ``pair`` (audit AC-01) restricts the restore to one (app, source)
    matrix leg's transfer assets, so a per-leg consumer (the slim
    build-apps job) downloads only its own base input instead of every
    leg's.  Plain-named assets carry no pair in their name and are
    never restored under a pair filter.
    """
    dirs = LAYOUTS[layout]
    wanted = {
        group for group in GROUPS if group in dirs and (only is None or group in only)
    }
    names = list_asset_names(tag, repository)
    if pair is not None:
        pair_app, pair_source = pair
        names = [
            name
            for name in names
            if (parsed_name := parse_transfer_asset_name(name)) is not None
            and parsed_name[1] == pair_app
            and parsed_name[2] == pair_source
        ]
    collected: dict[str, list[Path]] = {group: [] for group in GROUPS}
    if layout == "build":
        # Resume path (C4-07/C3-10): when the release is already
        # PUBLISHED, finalization completed in the earlier attempt —
        # transfer assets were removed before publishing, so there is
        # nothing to collect, and the draft-only invariants below
        # (APKs imply their apk-sources payload) do not hold.  Return
        # empty groups so a re-run can proceed to create_release's
        # published-release resume instead of dying here.  A failed
        # lookup degrades to the strict draft behavior below (with a
        # warning): strict is always safe, just not resumable.
        try:
            info = release_info(tag, repository)
        except ReleaseInfoError as error:
            print(
                f"::warning::Could not read release {tag} to check "
                f"for the resume path: {error}. Continuing with the "
                "strict draft checks.",
                flush=True,
            )
            info = None
        if info is not None and not info.get("isDraft"):
            print(
                f"::warning::Release {tag} is already published; "
                "collect has nothing to restore for the resume path.",
                flush=True,
            )
            return collected
    if "apks" in wanted:
        # Invariant of the build job: the apk-sources upload precedes the
        # build, and the APK upload requires a successful build, so a draft
        # holding APKs always holds its apk-sources transfer asset.  Run #9
        # broke this: `gh release upload file#name` sets a label, not the
        # name, so the transfer assets landed under plain basenames and
        # collect silently restored only the APK.  Fail here, loudly,
        # instead of restoring unattributed APKs and failing downstream.
        apk_names = [name for name in names if name.endswith(".apk")]
        has_apk_sources = any(
            (parsed := parse_transfer_asset_name(name)) is not None
            and parsed[0] == KIND_APK_SOURCES
            for name in names
        )
        if apk_names and not has_apk_sources:
            raise RuntimeError(
                f"Draft release {tag} has {len(apk_names)} APK asset(s) but "
                "no ci-transfer-apk-sources asset. The build jobs' transfer "
                "uploads did not land under their transfer names, so "
                "per-app attribution is unavailable. Refusing to restore "
                "APKs without it."
            )
    # Every listed transfer asset in a wanted group must end up on disk at
    # its expected path.  Run #9's collect exited 0 having restored only
    # the APK: the transfer assets had been uploaded under their plain
    # basenames (gh's `file#label` sets a label, not the name), so the
    # name-based matching skipped them all silently and the run failed far
    # downstream with a misleading error.  Reconcile loudly instead.
    expected: dict[str, Path] = {}

    # apk-sources metadata first: provenance for the release notes.
    if "apks" in wanted:
        for name in names:
            parsed = parse_transfer_asset_name(name)
            if parsed and parsed[0] == KIND_APK_SOURCES:
                _, app, source, _ = parsed
                target = root / dirs["apks"] / f"apk-{app}-{source}" / "apk-sources.json"
                download_asset(tag, repository, name, target)
                expected[name] = target
    apk_asset_sources: dict[str, str] = {}
    apk_owner = (
        _apk_owners(root / dirs["apks"], apk_asset_sources)
        if "apks" in wanted
        else {}
    )
    restored: set[str] = set(expected)

    # Build-status records second, before any APK is attributed: the
    # provenance metadata CANNOT attribute final APKs (apk-sources.json
    # records the BASE apk's file name, never the signed output's), so
    # record_build_status.py writes the output names into the status
    # payload itself (`apk=` lines / `output_apks`).  Run #11 shipped a
    # published release whose summary still said "Successful: 0,
    # Failed: 1 - UNKNOWN" because every APK landed in unattributed/.
    if "apks" in wanted and "build-results" in wanted:
        for name in names:
            parsed = parse_transfer_asset_name(name)
            if not parsed or parsed[0] != KIND_BUILD_STATUS:
                continue
            _, app, source, filename = parsed
            target = root / dirs["build-results"] / filename
            download_asset(tag, repository, name, target)
            expected[name] = target
            restored.add(name)
            collected["build-results"].append(target)
            if layout == "build":
                merged = root / "failure-results" / filename
                merged.parent.mkdir(parents=True, exist_ok=True)
                if target.is_file():
                    merged.write_bytes(target.read_bytes())
            for output_name in _recorded_output_apks(target):
                # Registers both the recorded local name and the
                # GitHub-sanitized asset form (spaces -> dots); a
                # distinct recorded name sanitizing to an asset name
                # already claimed raises instead of overwriting.
                _register_apk_owner(
                    apk_owner, apk_asset_sources, output_name, (app, source)
                )

    for name in names:
        if not name or name == "virustotal-cache-v1.json":
            continue
        parsed = parse_transfer_asset_name(name)
        if parsed is not None:
            kind, app, source, filename = parsed
            if kind == KIND_APK_SOURCES or name in restored:
                continue
            group = {
                KIND_BUILD_STATUS: "build-results",
                KIND_DOWNLOAD_STATUS: "download-results",
                KIND_VT_REPORT: "vt-chunks",
                KIND_BASE_INPUT: "base-inputs",
                KIND_BASE_MANIFEST: "base-manifests",
                KIND_PROVIDER_OUTCOMES: "provider-outcomes",
            }.get(kind)
            if group is None or group not in wanted:
                continue
            if (
                layout == "details"
                and kind == KIND_BASE_INPUT
                and filename not in DETAILS_BASE_INPUT_FILES
            ):
                # E4-01: skip the base APK bytes (see
                # DETAILS_BASE_INPUT_FILES) — the details generator
                # never opens them.
                continue
            if group == "vt-chunks":
                target = root / dirs[group] / f"{app}-{source}" / filename
            elif group in ("base-inputs", "base-manifests"):
                target = root / dirs[group] / f"base-input-{app}-{source}" / filename
            else:
                target = root / dirs[group] / filename
            download_asset(tag, repository, name, target)
            expected[name] = target
            collected[group].append(target)
            if layout == "build" and group in ("build-results", "download-results"):
                merged = root / "failure-results" / filename
                merged.parent.mkdir(parents=True, exist_ok=True)
                if target.is_file():
                    merged.write_bytes(target.read_bytes())
            if layout == "build" and group in ("base-inputs", "base-manifests"):
                # W2-41: base-manifests land in the same mirror the
                # VT gate and the persist snapshot read
                # (base-apk-inputs/<pair>/manifest.json) -- the
                # manifest-only collect gives create-release exactly
                # what it consumes without the ~8 GB of base APKs.
                mirror = root / "base-apk-inputs" / f"base-input-{app}-{source}" / filename
                mirror.parent.mkdir(parents=True, exist_ok=True)
                if target.is_file():
                    mirror.write_bytes(target.read_bytes())
            continue
        if name.endswith(".apk") and "apks" in wanted:
            owner = apk_owner.get(name)
            if owner is None:
                # Unknown APK asset (should not happen): keep it visible
                # rather than dropping it silently.
                target = root / dirs["apks"] / "unattributed" / name
            else:
                app, source = owner
                target = root / dirs["apks"] / f"apk-{app}-{source}" / name
            download_asset(tag, repository, name, target)
            collected["apks"].append(target)

    if layout == "details" and "virustotal_base_results.json" in names:
        download_asset(
            tag, repository, "virustotal_base_results.json",
            root / "virustotal_base_results.json",
        )
    if layout == "details" and "virustotal_exclusions.json" in names:
        # The generator reads the gate's decision from this path
        # (RC-E E-ARCH-2): the published release carries it as a
        # plain asset, and without it a rebuild would list withheld
        # apps as shipped.
        download_asset(
            tag, repository, "virustotal_exclusions.json",
            root / "virustotal_exclusions.json",
        )
    if layout == "details" and "virustotal_final_results.json" in names:
        # The generator states the release's final-APK scan coverage
        # from this report (W2-31/W3-08): the scan-final-apks job
        # published it as a plain asset, and without it a rebuild
        # could not distinguish "final APKs scanned" from "not
        # scanned" and would stay silent about the difference.
        download_asset(
            tag, repository, "virustotal_final_results.json",
            root / "virustotal_final_results.json",
        )
    if layout == "details" and not collected["build-results"]:
        # A published release carries no ci-transfer-* assets —
        # finalization is required to delete them all before
        # publishing (RC-E E-ARCH-1) — so there are no build-status
        # payloads to restore.  The persistent input the rebuild can
        # actually use is the archive the original run committed:
        # release-details/<tag>/apps/<app>/variants/<source>/developer/
        # holds each variant's build-report.json and status files.
        restored = _restore_details_from_archive(tag, root, dirs)
        collected["build-results"].extend(restored)
        if not restored:
            print(
                "::warning::Rebuild collect found no build-status "
                f"transfer assets on release {tag} and no committed "
                f"archive under release-details/{tag}; the details "
                "generator will have no build reports.",
                flush=True,
            )
    missing = sorted(
        name for name, target in expected.items() if not target.is_file()
    )
    if missing:
        raise RuntimeError(
            f"Collect from draft release {tag} did not restore "
            f"{len(missing)} transfer asset(s): {', '.join(missing)}. "
            f"Expected them under {root}; release assets seen: "
            f"{', '.join(names)}"
        )
    unparsed = sorted(
        name for name in names
        if name.startswith(TRANSFER_PREFIX)
        and parse_transfer_asset_name(name) is None
    )
    if unparsed:
        raise RuntimeError(
            f"Draft release {tag} has transfer asset(s) whose names do not "
            "parse as ci-transfer-<kind>--<app>--<source>--<file>: "
            f"{', '.join(unparsed)}"
        )
    return collected


def _restore_details_from_archive(
    tag: str, root: Path, dirs: dict[str, str]
) -> list[Path]:
    """Rebuild details inputs from the committed release-details archive.

    Returns the build report files restored into the details layout's
    build-results directory (empty when no archive exists).
    """
    archive = root / "release-details" / tag / "apps"
    if not archive.is_dir():
        return []
    build_dir = root / dirs["build-results"]
    download_dir = root / dirs["download-results"]
    restored: list[Path] = []
    for report_path in sorted(archive.rglob("developer/build-report.json")):
        try:
            payload = json.loads(report_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(payload, dict):
            continue
        app = str(payload.get("app_name") or "")
        source = str(payload.get("source") or "")
        if not app or not source:
            continue
        developer = report_path.parent
        target = build_dir / f"{app}-{source}.json"
        build_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(report_path, target)
        restored.append(target)
        for archived_name, target_dir, suffix in (
            ("build-status.txt", build_dir, "build"),
            ("download-status.txt", download_dir, "download"),
        ):
            archived = developer / archived_name
            if archived.is_file():
                target_dir.mkdir(parents=True, exist_ok=True)
                shutil.copy2(
                    archived, target_dir / f"{app}-{source}-{suffix}.txt"
                )
    return restored


def _recorded_output_apks(status_path: Path) -> list[str]:
    """Output APK names recorded in a restored build-status payload.

    ``record_build_status.py`` writes ``apk=<name>`` lines into the
    status text and an ``output_apks`` list into the report JSON.
    Either form attributes the job's signed APK asset(s); a missing or
    unreadable payload simply yields no names.
    """
    if not status_path.is_file():
        return []
    if status_path.suffix == ".json":
        try:
            payload = json.loads(status_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return []
        if isinstance(payload, dict):
            return [
                str(item)
                for item in payload.get("output_apks") or []
                if isinstance(item, str) and item
            ]
        return []
    names: list[str] = []
    for line in status_path.read_text(
        encoding="utf-8", errors="replace"
    ).splitlines():
        if "<<EOF" in line:
            # Everything past the first heredoc marker is free-form
            # log text, not key=value fields (same rule as
            # prepare_release_assets.recorded_output_apks; the two
            # parsers must agree — AO-SCR-05).  A log line starting
            # with "apk=" must never attribute an asset.
            break
        if line.startswith("apk=") and line[4:].strip():
            names.append(line[4:].strip())
    return names


def _register_apk_owner(
    owners: dict[str, tuple[str, str]],
    asset_sources: dict[str, str],
    raw_name: str,
    owner: tuple[str, str],
) -> None:
    """Register one recorded APK name in the attribution map.

    Both the recorded (local) form and the GitHub-sanitized asset
    form become keys.  Two DISTINCT recorded names that sanitize to
    the same asset name would make attribution ambiguous — the later
    registration would silently overwrite the earlier one, and each
    name would satisfy the other's expected-set entries — so fail
    loudly instead.  ``asset_sources`` tracks, per sanitized asset
    name, the recorded name that claimed it.
    """
    base = Path(raw_name).name
    asset = github_asset_name(base)
    previous = asset_sources.get(asset)
    if previous is not None and previous != base:
        raise RuntimeError(
            "APK name collision: "
            f"{previous!r} and {base!r} both map to the GitHub asset "
            f"name {asset!r}; refusing to attribute release assets "
            "ambiguously."
        )
    asset_sources[asset] = base
    owners[base] = owner
    owners[asset] = owner


def _apk_owners(
    all_apks: Path, asset_sources: dict[str, str] | None = None
) -> dict[str, tuple[str, str]]:
    """Map APK file names to (app, source) from apk-sources metadata.

    Provenance entries name the BASE apk each build consumed, so this
    alone cannot attribute the signed outputs (see the build-status
    pre-pass in collect_assets); it remains as a fallback for any asset
    whose name does match a recorded file name.
    """
    owners: dict[str, tuple[str, str]] = {}
    if asset_sources is None:
        asset_sources = {}
    if not all_apks.is_dir():
        return owners
    for metadata_path in sorted(all_apks.rglob("apk-sources.json")):
        try:
            payload = json.loads(metadata_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(payload, list):
            continue
        for item in payload:
            if not isinstance(item, dict):
                continue
            app = str(item.get("app_name") or "").strip()
            source = str(item.get("patch_source") or "").strip()
            for key in ("apk", "path", "file", "filename"):
                value = str(item.get(key) or "").strip()
                if value:
                    _register_apk_owner(owners, asset_sources, value, (app, source))
    return owners


def remove_transfer_assets(tag: str, repository: str) -> list[str]:
    """Delete every transfer-only asset from the release; return removed names.

    The deletion goes through the paced bulk path (W2-40): at full
    scale this is ~700 calls, the largest single mutation burst of
    the publish flow.
    """
    names = [
        name for name in list_asset_names(tag, repository)
        if is_transfer_asset(name)
    ]
    return delete_assets(tag, repository, names)


# Run tags are JST timestamps (scripts/generate_release_tag.py).  Only
# draft releases carrying such a tag can be a failed/cancelled run's
# leftover transfer hub; everything else (published releases, the
# functional cache drafts) must never be auto-deleted.
RUN_TAG_PATTERN = re.compile(r"^\d{4}\.\d{2}\.\d{2}\.\d{4}$")

# Belt-and-braces deny-list on top of the tag pattern: the cache drafts
# carry untagged-* tags, so the pattern already excludes them.
CACHE_RELEASE_TITLES = frozenset(
    {"Automated patch bundle cache", "Automated base APK cache"}
)

# Run tags are minute-granular and all runs share one draft namespace,
# so a young timestamp-tagged draft may be ANOTHER RUN STILL IN
# FLIGHT.  Only drafts at least this old can be a finished run's
# leftover; anything younger (or of unknown age) is kept.
#
# PREMISE (AO-SCR-07): no run can legitimately still be in flight
# after 24 hours — every job in build.yml carries a timeout whose
# worst-case sum is far below 24h, and GitHub cancels queued runs
# long before that.  If job timeouts ever grow toward this bound,
# raise it in step.
MIN_STALE_DRAFT_AGE = timedelta(hours=24)


def list_releases(repository: str) -> list[dict]:
    # --limit 1000 (AO-SCR-07): at 200, stale drafts older than the
    # 200 most recent releases fell outside the sweep's view forever.
    # 1000 is gh's accepted range for this command and covers years of
    # daily runs; the sweep only deletes timestamp-tagged drafts that
    # pass every other rail in is_stale_run_draft.
    result = run(
        [
            "gh", "release", "list",
            "--repo", repository,
            "--limit", "1000",
            "--json", "tagName,isDraft,name,createdAt",
        ]
    )
    payload = json.loads(result.stdout or "[]")
    return [item for item in payload if isinstance(item, dict)]


def delete_release(tag: str, repository: str) -> None:
    """Delete a release object by tag.

    ``--cleanup-tag`` is deliberately NOT passed: a never-published
    draft's tag ref only materializes on publish, and deleting git refs
    is not housekeeping's business.  Only the release object goes.
    """
    run(
        [
            "gh", "release", "delete", tag,
            "--repo", repository,
            "--yes",
        ]
    )


def _release_created_at(release: dict) -> datetime | None:
    raw = str(release.get("createdAt") or "").strip()
    if not raw:
        return None
    try:
        parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def is_stale_run_draft(
    release: dict, current_tag: str, *, now: datetime | None = None
) -> bool:
    """True only for another run's leftover transfer draft."""
    tag = str(release.get("tagName") or "")
    if tag == current_tag:
        return False
    if not release.get("isDraft"):
        return False
    if str(release.get("name") or "") in CACHE_RELEASE_TITLES:
        return False
    if RUN_TAG_PATTERN.match(tag) is None:
        return False
    created = _release_created_at(release)
    if created is None:
        # Unknown age: never delete what might be in flight.
        return False
    return (now or datetime.now(timezone.utc)) - created >= MIN_STALE_DRAFT_AGE


def cleanup_stale_drafts(
    current_tag: str, repository: str, *, now: datetime | None = None
) -> dict:
    """Delete previous runs' leftover transfer drafts.

    Housekeeping, never a gate: a failed listing aborts the sweep and
    a failed deletion is logged and skipped; the caller's build is
    unaffected either way.  This run's own draft is kept, published
    releases are kept, drafts younger than MIN_STALE_DRAFT_AGE are
    kept (they may belong to a run still in flight), and the
    functional cache drafts are kept (their untagged-* tags never
    match the run-tag pattern).
    """
    now = now or datetime.now(timezone.utc)
    summary: dict = {"deleted": [], "failed": [], "footprints": {}}
    reclaimed_bytes = 0
    for release in list_releases(repository):
        if not is_stale_run_draft(release, current_tag, now=now):
            continue
        tag = str(release.get("tagName") or "")
        # W2-26: account for what the sweep reclaims.  The footprint
        # lookup is best-effort — accounting must never turn
        # housekeeping into a failure.
        try:
            sizes = _paginated_asset_sizes(tag, repository)
            footprint = {
                "assets": len(sizes),
                "bytes": sum(size for _, size in sizes),
            }
        except Exception as exc:  # noqa: BLE001 - housekeeping
            print(f"::warning::Could not measure stale draft {tag}: {exc}")
            footprint = None
        try:
            delete_release(tag, repository)
        except Exception as exc:  # noqa: BLE001 - housekeeping
            print(f"::warning::Could not delete stale draft {tag}: {exc}")
            summary["failed"].append(tag)
            continue
        if footprint is not None:
            summary["footprints"][tag] = footprint
            reclaimed_bytes += footprint["bytes"]
            print(
                f"Deleted stale run draft: {tag} "
                f"({footprint['assets']} asset(s), "
                f"{footprint['bytes']} byte(s) reclaimed)"
            )
        else:
            print(f"Deleted stale run draft: {tag}")
        summary["deleted"].append(tag)
    summary["reclaimed_bytes"] = reclaimed_bytes
    return summary


def publish_draft(tag: str, repository: str, *, title: str, notes_file: Path) -> None:
    run(
        [
            "gh", "release", "edit", tag,
            "--repo", repository,
            "--title", title,
            "--notes-file", str(notes_file),
            "--draft=false",
        ]
    )


def _env_tag_repository() -> tuple[str, str]:
    tag = os.getenv("RELEASE_TAG", "").strip()
    repository = os.getenv("GITHUB_REPOSITORY", "").strip()
    if not tag:
        raise RuntimeError("RELEASE_TAG is required")
    if not repository:
        raise RuntimeError("GITHUB_REPOSITORY is required")
    return tag, repository


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    ensure = sub.add_parser("ensure", help="Create or reuse the run's draft release")
    ensure.add_argument("--title", default="")

    upload = sub.add_parser("upload", help="Upload files as release assets")
    upload.add_argument("paths", nargs="+")
    upload.add_argument("--kind", default="")
    upload.add_argument("--app", default="")
    upload.add_argument("--source", default="")

    collect = sub.add_parser("collect", help="Download assets into the legacy layout")
    collect.add_argument("--root", default=".")
    collect.add_argument(
        "--only", default="",
        help="Comma-separated groups to fetch (default: all): " + ",".join(GROUPS),
    )
    collect.add_argument("--layout", default="build", choices=sorted(LAYOUTS))
    collect.add_argument(
        "--app", default="",
        help="Only restore this app's transfer assets (requires --source)",
    )
    collect.add_argument(
        "--source", default="",
        help="Only restore this source's transfer assets (requires --app)",
    )

    cleanup = sub.add_parser("remove-transfer-assets", help="Delete transfer-only assets")

    sweep = sub.add_parser(
        "cleanup-stale",
        help="Delete previous runs' leftover transfer drafts (never fatal)",
    )

    publish = sub.add_parser("publish", help="Publish the draft release")
    publish.add_argument("--title", required=True)
    publish.add_argument("--notes-file", required=True)
    # A7-09: publishing bypasses every gate (integrity cross-check,
    # VirusTotal gate) that the workflow enforces before publishing.
    # The flag is required so a manual invocation cannot publish an
    # unverified draft by habit or typo; the operator must state
    # explicitly that the gates are being skipped.
    publish.add_argument(
        "--i-understand-gates-are-skipped",
        action="store_true",
        help="Required: acknowledge this publish skips all release gates",
    )

    args = parser.parse_args(argv)
    tag, repository = _env_tag_repository()

    if args.command == "ensure":
        title = args.title or f"Morphe AutoBuilds {tag}"
        ensure_draft(
            tag, repository, title=title,
            run_owner=os.getenv("GITHUB_RUN_ID", "").strip(),
        )
        print(f"Draft release ready: {tag}")
    elif args.command == "upload":
        # RC5-01: reject leading-dash basenames before uploading
        # anything.  The workflow feeds this command shell globs
        # (``upload *.apk``), and a workspace file named like
        # ``--kind=build-status.apk`` would otherwise be consumed by
        # argparse as an OPTION -- silently re-attributing another
        # file's upload or corrupting its transfer name -- while a
        # ``-x.apk`` aborts the whole leg with an opaque argparse
        # error.  Call sites pass ``--`` before the glob so such a
        # name arrives here as a path; fail the leg explicitly,
        # naming the file, and upload nothing.
        for raw in args.paths:
            if Path(raw).name.startswith("-"):
                parser.error(
                    "refusing to upload a file whose name starts "
                    f"with '-': {Path(raw).name!r}"
                )
        for raw in args.paths:
            path = Path(raw)
            asset_name = (
                transfer_asset_name(args.kind, args.app, args.source, path.name)
                if args.kind
                else path.name
            )
            upload_asset(tag, repository, path, asset_name=asset_name)
            print(f"Uploaded asset: {asset_name}")
    elif args.command == "collect":
        only = {item.strip() for item in args.only.split(",") if item.strip()} or None
        pair = None
        if args.app or args.source:
            if not (args.app and args.source):
                parser.error("collect --app and --source must be given together")
            pair = (args.app, args.source)
        collected = collect_assets(
            tag, repository, Path(args.root), only=only, layout=args.layout,
            pair=pair,
        )
        for kind, paths in collected.items():
            print(f"{kind}: {len(paths)} file(s)")
    elif args.command == "remove-transfer-assets":
        removed = remove_transfer_assets(tag, repository)
        print(f"Removed {len(removed)} transfer asset(s)")
    elif args.command == "cleanup-stale":
        # Housekeeping must never fail a build: report and exit 0.
        try:
            summary = cleanup_stale_drafts(tag, repository)
            print(
                "Stale draft cleanup: "
                f"{len(summary['deleted'])} deleted, "
                f"{len(summary['failed'])} failed"
            )
        except Exception as exc:  # noqa: BLE001 - housekeeping
            print(f"::warning::Stale draft cleanup skipped: {exc}")
    elif args.command == "publish":
        if not args.i_understand_gates_are_skipped:
            parser.error(
                "publish skips the integrity and VirusTotal gates; "
                "re-run with --i-understand-gates-are-skipped to "
                "acknowledge that explicitly"
            )
        publish_draft(
            tag, repository, title=args.title, notes_file=Path(args.notes_file)
        )
        print(f"Published release: {tag}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
