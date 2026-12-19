#!/usr/bin/env python3
"""Back up the cache drafts AND the code to a second account's repo.

R7-B-04 (third-party audit, round 7): the two durable cache drafts
(``base-apk-cache-v4-ja-jp-px9a-split`` and ``patch-bundle-cache-v1``)
live only in this repository.  If the owning account is lost — this
account was suspended once already — every cached base APK and patch
bundle is lost with it, and sources whose upstream has since died
become unbuildable forever.

Owner ruling (2026-12-10, destination changed 2026-12-19): the
backup destination is a PRIVATE repository on a DIFFERENT account,
named only in the ``BACKUP_REPO`` secret (never in this public
code, logs, or issues), and the code is backed up too
("コードもバックアップ").

What this script does, at the scheduled operations cadence only:

- Caches: mirror each cache draft to a same-named draft in the
  backup repo.  Changed-only: asset names, server-side ``sha256:``
  digests and sizes are compared first; only differing assets are
  downloaded from the home repo and re-uploaded, and assets that no
  longer exist at home are deleted from the backup.  A steady-state
  run therefore moves no payload bytes at all.
- Code: push the current ``HEAD`` to the ``almeki-main`` branch of
  the backup repo over the PAT-authenticated HTTPS remote.
  Fast-forward only — the backup branch is this repository's own
  history chain, so a non-fast-forward means something is wrong and
  the push is refused (never forced).

Failures surface (PDCA P-21): backup mode used to warn and exit 0
on any failure, so a dead token or a diverged mirror could stop
the backup silently for months.  Now every requested component is
attempted (a partial success is kept, never rolled back), and the
result is reported three ways:

- Exit code: 0 = every requested component succeeded; 1 = partial
  or total backup failure, or the issue sync below failed; 2 =
  configuration error (no home repo, no backup token, or nothing
  requested).  The backup job is separate from the build, so a
  non-zero exit fails only that job.
- Issue: a failure opens or updates one deduplicated issue in the
  home repository (exact-title match, same shape as the Japan
  egress degraded issue); a fully successful backup closes it.
  ``--no-issue`` skips this for local runs.
- State: the last attempt, the last FULL success and per-component
  last successes are recorded in a small JSON state, mirrored to a
  ``backup-state-v1`` draft in the backup repository (disable with
  ``--no-remote-state``) and, when ``--state-file`` is given, to
  that local path for the workflow to persist.  ``--check-freshness``
  reads the state back and surfaces a last success older than
  ``--max-age-days`` (default 5 days) through the same issue, so a
  backup that stops running at all is visible too.

``--restore`` is an operator-run recovery action: failures are
loud and exit non-zero, and it touches neither the issue nor the
state.

Authentication: home-repo operations use the ambient ``GH_TOKEN``
(the workflow passes ``github.token``); backup-repo operations use
``BACKUP_REPO_TOKEN`` (the workflow passes ``secrets.PAT``).  The
token is handed to ``gh``/``git`` through the environment or the
remote URL built in memory only — it is never printed, and error
messages are scrubbed of it before logging.  The PAT needs Contents
Read and write AND Workflows Read and write on the backup repo:
the code mirror pushes ``.github/workflows/*`` and GitHub rejects
that from a PAT without the workflow permission (2026-12-19).

Stdlib only, and no ``src`` imports: the two cache tags below are
repeated from ``src/cache_policy.py`` (the registry of record) and
cross-checked against it by the tests, so the two cannot drift.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

BACKUP_BRANCH = "almeki-main"

# The drafts mirrored by this backup (registry of record:
# src/cache_policy.CACHE_DRAFTS — the "base-apk" and "patch-bundle"
# entries; the job-log archive is evidence, not build input, and is
# deliberately not mirrored).
CACHE_DRAFT_TAGS: tuple[str, ...] = (
    "base-apk-cache-v4-ja-jp-px9a-split",
    "patch-bundle-cache-v1",
)

# Large base APKs move through the asset-by-id API download and
# `gh release upload`; a healthy
# transfer of the largest single asset finishes far inside this bound,
# and the bound keeps a stalled transfer from eating the operations
# job's timeout.
TRANSFER_TIMEOUT_SECONDS = 1800

# One transient transfer failure (e.g. an upload-body HTTP 408
# inactivity timeout, 2026-12-19 run 50463013728) must not fail a
# whole cache component after hundreds of assets already copied:
# retry the single asset a bounded number of times.  Non-transient
# errors (auth, not-found, validation) still fail immediately.
TRANSFER_ATTEMPTS = 3
TRANSFER_RETRY_DELAYS = (5.0, 15.0)
_TRANSIENT_MARKERS = (
    "http 408", "http 429", "http 500", "http 502", "http 503",
    "http 504", "timed out", "timeout", "connection reset",
    "connection aborted", "broken pipe", "eof occurred",
    "temporarily unavailable",
)


def _is_transient(detail: str) -> bool:
    lowered = detail.lower()
    return any(marker in lowered for marker in _TRANSIENT_MARKERS)

# Failure surfacing (P-21).  The issue title is the dedup key: it
# must stay stable, or continued failures would file duplicates and
# recovery would not find the issue to close.
ISSUE_TITLE = "Repository backup is failing"
STATE_TAG = "backup-state-v1"
STATE_ASSET = "backup-state.json"
# A last full success older than this is stale: several scheduled
# cycles were missed or failed.
DEFAULT_MAX_AGE_DAYS = 5.0


class BackupError(RuntimeError):
    """A backup/restore operation failed in an understood way."""


@dataclass(frozen=True)
class AssetRecord:
    asset_id: int
    name: str
    digest: str  # "sha256:..." or "" when the server reports none
    size: int
    state: str = "uploaded"  # "starter" = interrupted upload


@dataclass
class SyncStats:
    copied: list[str] = field(default_factory=list)
    deleted: list[str] = field(default_factory=list)
    unchanged: int = 0


def _child_env(token: str | None) -> dict[str, str]:
    """Environment for a `gh` child: only the token for THIS call.

    The workflow environment also carries the backup PAT; handing
    the whole environment to every `gh` invocation would expose
    the backup credential to home-repo calls (and vice versa).
    """
    env = dict(os.environ)
    for name in ("BACKUP_REPO_TOKEN", "PAT", "GITHUB_TOKEN"):
        env.pop(name, None)
    if token:
        env["GH_TOKEN"] = token
    return env


def check_repo_access(
    repository: str, token: str | None, *, role: str
) -> None:
    """Fail loudly, with the remedy named, when a repo is unreachable.

    A 404 here means the token cannot see the repository at all
    (expired/revoked PAT, missing permission, or the repository
    does not exist) — GitHub deliberately answers 404 for private
    repositories the caller cannot access.  Without this preflight
    that condition surfaced as misleading per-draft "does not
    exist" errors.
    """
    result = run_gh(
        ["gh", "api", f"repos/{repository}", "--jq", ".full_name"],
        token=token,
    )
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip()
        raise BackupError(
            f"Cannot access the {role} repository {repository}: "
            f"{detail}. Check that the secret/token for this "
            "repository is valid, unexpired, and granted access "
            "to it (a private repository the token cannot see "
            "answers 404)."
        )


def run_gh(
    command: list[str], *, token: str | None, timeout: float = 300
) -> subprocess.CompletedProcess[str]:
    """Run one `gh` command with an explicit token (module-level seam
    so the tests can substitute a fake `gh`)."""
    env = _child_env(token)
    return subprocess.run(
        command, check=False, text=True, capture_output=True,
        timeout=timeout, env=env,
    )


def run_gh_to_file(
    command: list[str], *, token: str | None, destination: Path,
    timeout: float = TRANSFER_TIMEOUT_SECONDS,
) -> subprocess.CompletedProcess[str]:
    """Run one `gh` command streaming stdout to ``destination``.

    Binary-safe counterpart of :func:`run_gh` (module-level seam so
    the tests can substitute a fake `gh`): asset bytes must never
    pass through text capture, and a multi-hundred-megabyte base APK
    must not be buffered in memory either.
    """
    env = _child_env(token)
    with destination.open("wb") as handle:
        return subprocess.run(
            command, check=False, stdout=handle,
            stderr=subprocess.PIPE, text=True,
            timeout=timeout, env=env,
        )


def run_git(
    command: list[str], *, cwd: Path, env: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        command, check=False, text=True, capture_output=True,
        timeout=600, cwd=str(cwd), env=env,
    )


def _release_id(repository: str, tag: str, token: str | None) -> str | None:
    """Numeric REST id of a release, or None when it does not exist.

    The releases mirrored here are DRAFTS, and the by-tag endpoint
    answers 404 for drafts even when they exist — so a by-tag
    "not found" is re-checked against the releases list, where
    drafts are visible.  Only a tag absent from the list too is
    genuinely missing.  A failed list lookup raises: degrading
    to None misdiagnosed inaccessible repositories as missing
    drafts.
    """
    result = run_gh(
        [
            "gh", "api", f"repos/{repository}/releases/tags/{tag}",
            "--jq", ".id",
        ],
        token=token,
    )
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip()
        if "not found" in detail.lower() or "404" in detail:
            return _release_id_from_list(repository, tag, token)
        raise BackupError(
            f"Could not read release {tag} in {repository}: {detail}"
        )
    release_id = (result.stdout or "").strip()
    if not release_id.isdigit():
        raise BackupError(
            f"Could not resolve the numeric id of release {tag} in "
            f"{repository}"
        )
    return release_id


def _release_id_from_list(
    repository: str, tag: str, token: str | None
) -> str | None:
    """Id of ``tag`` from the releases list (drafts included)."""
    result = run_gh(
        [
            "gh", "api", "--paginate",
            f"repos/{repository}/releases?per_page=100",
            "--jq", ".[] | [.id, .tag_name] | @tsv",
        ],
        token=token,
    )
    if result.returncode != 0:
        # Never degrade to "not found": that misdiagnosed an
        # inaccessible repository / invisible drafts as a missing
        # cache draft (2026-12-17 backup failures).
        raise BackupError(
            f"Could not list releases in {repository} while "
            f"resolving draft {tag}: "
            f"{(result.stderr or '').strip()}"
        )
    for line in (result.stdout or "").splitlines():
        raw_id, _, listed_tag = line.partition("\t")
        if listed_tag.strip() == tag and raw_id.strip().isdigit():
            return raw_id.strip()
    return None


def list_records(
    repository: str, tag: str, token: str | None
) -> list[AssetRecord] | None:
    """Every asset on the release, or None when it does not exist.

    Uses the paginated REST assets endpoint (the single-fetch view
    truncates at 100 assets and exposes no digests — RC-A A1-F01 /
    C4-12, same as draft_release).
    """
    release_id = _release_id(repository, tag, token)
    if release_id is None:
        return None
    result = run_gh(
        [
            "gh", "api", "--paginate",
            f"repos/{repository}/releases/{release_id}/assets?per_page=100",
            "--jq",
            '.[] | [.id, .name, (.digest // ""), (.size // 0), (.state // "uploaded")] | @tsv',
        ],
        token=token,
    )
    if result.returncode != 0:
        raise BackupError(
            f"Could not list assets of release {tag} in {repository}: "
            f"{(result.stderr or '').strip()}"
        )
    records: list[AssetRecord] = []
    for line in result.stdout.splitlines():
        if not line.strip():
            continue
        parts = line.split("\t")
        if len(parts) == 4:
            parts.append("uploaded")
        if len(parts) != 5:
            raise BackupError(
                f"Malformed asset record for release {tag} in "
                f"{repository}: {line!r}"
            )
        asset_id, name, digest, size, state = parts
        try:
            records.append(
                AssetRecord(
                    asset_id=int(asset_id),
                    name=name.strip(),
                    digest=digest.strip(),
                    size=int(size or 0),
                    state=state.strip() or "uploaded",
                )
            )
        except ValueError as error:
            raise BackupError(
                f"Malformed asset record for release {tag} in "
                f"{repository}: {line!r}"
            ) from error
    return records


def ensure_draft(
    repository: str, tag: str, token: str | None,
    *, title: str | None = None, notes: str | None = None,
) -> None:
    """Create the mirror draft in the destination repo when absent."""
    if _release_id(repository, tag, token) is not None:
        return
    result = run_gh(
        [
            "gh", "release", "create", tag,
            "--repo", repository,
            "--draft",
            "--title", title or f"Cache backup mirror: {tag}",
            "--notes",
            notes or (
                "Mirror of the same-named cache draft in the primary "
                "repository, maintained by "
                "scripts/backup_cache_drafts.py (R7-B-04). "
                "Never publish this draft."
            ),
        ],
        token=token,
    )
    if result.returncode != 0:
        # A concurrent creator is fine: re-check before giving up.
        if _release_id(repository, tag, token) is None:
            raise BackupError(
                f"Could not create backup draft {tag} in "
                f"{repository}: {(result.stderr or '').strip()}"
            )


def _download_asset_once(
    repository: str, tag: str, record: AssetRecord, directory: Path,
    token: str | None,
) -> Path:
    """Download one asset by numeric id, size-verified.

    NOT ``gh release download <tag>``: the mirrored releases are
    drafts and by-tag resolution answers 404 for drafts (verified
    against the real cache drafts and run draft 2026.12.10.1724 on
    2026-12-10 — by-tag 404, list + asset-by-id served the bytes
    with matching sha256).  ``list_records`` already resolved the
    asset's numeric id, so the download needs no tag lookup at all.
    The byte count must match the listed size exactly: a truncated
    transfer must fail here, never be re-uploaded as the backup.
    """
    path = directory / record.name
    partial = directory / f"{record.name}.part"
    result = run_gh_to_file(
        [
            "gh", "api",
            f"repos/{repository}/releases/assets/{record.asset_id}",
            "--header", "Accept: application/octet-stream",
        ],
        token=token, destination=partial,
        timeout=TRANSFER_TIMEOUT_SECONDS,
    )
    size = partial.stat().st_size if partial.is_file() else -1
    # Size alone does not prove the bytes: when the server reported
    # a digest, the downloaded file must hash to it before it may
    # be re-uploaded as the backup (or restored over the live cache).
    if (
        result.returncode == 0
        and size == record.size
        and record.digest.startswith("sha256:")
    ):
        import hashlib

        hasher = hashlib.sha256()
        with partial.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                hasher.update(chunk)
        actual = hasher.hexdigest()
        if actual != record.digest[7:].lower():
            partial.unlink(missing_ok=True)
            raise BackupError(
                f"Downloaded asset {record.name} of {tag} from "
                f"{repository} failed sha256 verification"
            )
    if result.returncode != 0 or size != record.size:
        partial.unlink(missing_ok=True)
        raise BackupError(
            f"Could not download asset {record.name} of {tag} from "
            f"{repository}: {(result.stderr or '').strip()}"
            + (
                f" (got {size} byte(s), expected {record.size})"
                if result.returncode == 0 else ""
            )
        )
    partial.replace(path)
    return path


def _download_asset(
    repository: str, tag: str, record: AssetRecord, directory: Path,
    token: str | None,
) -> Path:
    for attempt in range(TRANSFER_ATTEMPTS):
        try:
            return _download_asset_once(
                repository, tag, record, directory, token
            )
        except BackupError as error:
            if attempt + 1 >= TRANSFER_ATTEMPTS or not _is_transient(
                str(error)
            ):
                raise
            time.sleep(TRANSFER_RETRY_DELAYS[attempt])
    raise AssertionError("unreachable")


def _upload_asset(
    repository: str, tag: str, path: Path, token: str | None
) -> None:
    for attempt in range(TRANSFER_ATTEMPTS):
        result = run_gh(
            [
                "gh", "release", "upload", tag, str(path),
                "--repo", repository,
                "--clobber",
            ],
            token=token, timeout=TRANSFER_TIMEOUT_SECONDS,
        )
        if result.returncode == 0:
            return
        detail = (result.stderr or "").strip()
        if attempt + 1 >= TRANSFER_ATTEMPTS or not _is_transient(detail):
            raise BackupError(
                f"Could not upload asset {path.name} to {tag} in "
                f"{repository}: {detail}"
            )
        time.sleep(TRANSFER_RETRY_DELAYS[attempt])


def _delete_asset(
    repository: str, record: AssetRecord, token: str | None
) -> None:
    result = run_gh(
        [
            "gh", "api", "-X", "DELETE",
            f"repos/{repository}/releases/assets/{record.asset_id}",
        ],
        token=token,
    )
    if result.returncode != 0:
        raise BackupError(
            f"Could not delete stale asset {record.name} in "
            f"{repository}: {(result.stderr or '').strip()}"
        )


def _assets_match(source: AssetRecord, dest: AssetRecord) -> bool:
    """Same stored bytes: digest when both sides report one, else size."""
    if source.digest and dest.digest:
        return source.digest == dest.digest
    return source.size == dest.size


def plan_changes(
    source: list[AssetRecord], dest: list[AssetRecord]
) -> tuple[list[str], list[AssetRecord]]:
    """(asset names to copy source→dest, dest records to delete)."""
    dest_by_name = {record.name: record for record in dest}
    source_names = {record.name for record in source}
    copy = [
        record.name
        for record in source
        # A starter source asset is an interrupted upload: mirroring
        # it would poison the backup, and its presence must not
        # cause the good backup copy to be deleted either.
        if record.state == "uploaded"
        and (
            record.name not in dest_by_name
            or dest_by_name[record.name].state != "uploaded"
            or not _assets_match(record, dest_by_name[record.name])
        )
    ]
    delete = [record for record in dest if record.name not in source_names]
    return copy, delete


def sync_draft(
    source_repository: str,
    dest_repository: str,
    tag: str,
    *,
    source_token: str | None,
    dest_token: str | None,
) -> SyncStats:
    """Mirror one cache draft source→dest, changed assets only."""
    source_records = list_records(source_repository, tag, source_token)
    if source_records is None:
        raise BackupError(
            f"Cache draft {tag} does not exist in {source_repository}"
        )
    if not source_records:
        # An existing-but-empty source would plan "copy nothing,
        # delete every backup asset" and report success — the
        # silent-empty shape of the draft-collect incident, here
        # with the backup itself as the victim.  A live cache draft
        # always holds assets; empty means the listing cannot be
        # trusted, so refuse and keep the backup untouched.
        raise BackupError(
            f"Cache draft {tag} in {source_repository} lists no "
            "assets; refusing to mirror an empty source over the "
            "backup"
        )
    ensure_draft(dest_repository, tag, dest_token)
    dest_records = list_records(dest_repository, tag, dest_token) or []
    copy, delete = plan_changes(source_records, dest_records)
    source_by_name = {record.name: record for record in source_records}
    stats = SyncStats(
        unchanged=len(source_records) - len(copy)
    )
    with tempfile.TemporaryDirectory(prefix="morphe-cache-backup-") as tmp:
        staging = Path(tmp)
        for name in copy:
            path = _download_asset(
                source_repository, tag, source_by_name[name],
                staging, source_token,
            )
            _upload_asset(dest_repository, tag, path, dest_token)
            stats.copied.append(name)
            path.unlink(missing_ok=True)
    for record in delete:
        _delete_asset(dest_repository, record, dest_token)
        stats.deleted.append(record.name)
    _verify_mirror(
        source_records, dest_repository, tag, dest_token
    )
    return stats


def _verify_mirror(
    source_records: list[AssetRecord], dest_repository: str,
    tag: str, dest_token: str | None,
) -> None:
    """Completion confirmation: the destination must now hold
    exactly the uploaded source assets (name + digest/size).

    Upload success alone does not prove the backup is usable at
    restore time; a silently incomplete mirror would only be
    discovered during recovery.
    """
    dest_records = list_records(dest_repository, tag, dest_token)
    if dest_records is None:
        raise BackupError(
            f"Backup verification failed: draft {tag} is missing "
            f"in {dest_repository} after sync"
        )
    dest_by_name = {r.name: r for r in dest_records}
    problems: list[str] = []
    for record in source_records:
        if record.state != "uploaded":
            continue
        dest = dest_by_name.get(record.name)
        if dest is None:
            problems.append(f"{record.name} missing")
        elif dest.state != "uploaded":
            problems.append(f"{record.name} not fully uploaded")
        elif not _assets_match(record, dest):
            problems.append(f"{record.name} digest/size mismatch")
    source_names = {
        r.name for r in source_records if r.state == "uploaded"
    }
    for name in dest_by_name:
        if name not in source_names and name not in {
            r.name for r in source_records
        }:
            problems.append(f"{name} unexpected in backup")
    if problems:
        raise BackupError(
            f"Backup verification failed for {tag} in "
            f"{dest_repository}: " + "; ".join(sorted(problems)[:10])
        )


def build_mirror_url(backup_repository: str, token: str = "") -> str:
    # P-79: the token never rides in the URL (process argv).  It is
    # handed to git through a credential helper that reads it from
    # the child environment; see mirror_code().  The token argument
    # is accepted for call-site compatibility and ignored.
    del token
    return f"https://github.com/{backup_repository}.git"


def mirror_code(
    repo_root: Path, remote_url: str, *, branch: str = BACKUP_BRANCH,
    secret: str = "",
) -> None:
    """Push HEAD to the backup branch, fast-forward only.

    No --force, ever: the backup branch is this repository's own
    history chain, so a rejected push means the histories diverged
    and a human must look.  The token reaches git via a credential
    helper reading the child environment (P-79), never argv, and is
    scrubbed from any error text before it can reach a log.
    """
    env = dict(os.environ)
    if secret:
        env["MORPHE_BACKUP_PUSH_TOKEN"] = secret
    helper = (
        "!f() { test \"$1\" = get && { echo username=x-access-token; "
        "echo \"password=$MORPHE_BACKUP_PUSH_TOKEN\"; }; }; f"
    )
    result = run_git(
        [
            "git",
            "-c",
            f"credential.helper={helper}",
            "push",
            remote_url,
            f"HEAD:refs/heads/{branch}",
        ],
        cwd=repo_root,
        env=env,
    )
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip()
        if secret:
            detail = detail.replace(secret, "***")
        hint = ""
        if "not found" in detail.lower() or "404" in detail:
            hint = (
                " The backup repository is not accessible with "
                "the backup token; check the PAT secret (expiry, "
                "permissions, repository access)."
            )
        raise BackupError(f"Code mirror push failed: {detail}{hint}")
    # Completion confirmation: the remote branch must point at
    # the HEAD that was just pushed.
    head = run_git(["git", "rev-parse", "HEAD"], cwd=repo_root)
    remote = run_git(
        [
            "git", "-c", f"credential.helper={helper}",
            "ls-remote", remote_url, f"refs/heads/{branch}",
        ],
        cwd=repo_root, env=env,
    )
    remote_sha = (remote.stdout or "").split()[0] if remote.stdout.split() else ""
    if (
        head.returncode != 0
        or remote.returncode != 0
        or remote_sha != (head.stdout or "").strip()
    ):
        detail = (remote.stderr or "").strip()
        if secret:
            detail = detail.replace(secret, "***")
        raise BackupError(
            "Code mirror verification failed: remote branch "
            f"{branch} does not point at the pushed HEAD. {detail}"
        )


def _warn(message: str) -> None:
    print(f"::warning::{message}", flush=True)


def _error(message: str) -> None:
    print(f"::error::{message}", flush=True)


def _now() -> datetime:
    """Current UTC time (module-level seam for the tests)."""
    return datetime.now(timezone.utc)


def _iso(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_iso(value: object) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _scrub(text: object, *secrets: str | None) -> str:
    result = str(text)
    for secret in secrets:
        if secret:
            result = result.replace(secret, "***")
            # Also mask the repository-name part of an owner/repo
            # destination appearing on its own.
            if "/" in secret:
                result = result.replace(secret.split("/", 1)[1], "***")
    return result


def _run_url() -> str:
    server = os.getenv("GITHUB_SERVER_URL", "").strip()
    repository = os.getenv("GITHUB_REPOSITORY", "").strip()
    run_id = os.getenv("GITHUB_RUN_ID", "").strip()
    if server and repository and run_id:
        return f"{server}/{repository}/actions/runs/{run_id}"
    return ""


# -- backup state -----------------------------------------------------
# {"version": 1, "last_attempt_at": iso, "last_success_at": iso|null,
#  "last_status": "success"|"partial"|"failure",
#  "failed_components": [name, ...],
#  "components": {name: {"last_success_at": iso|null,
#                        "last_error": str|null}}}
# last_success_at moves only on a FULL success (every requested
# component); a partial success updates only its own components, so
# freshness always measures a complete backup.


def _valid_state(value: object) -> dict | None:
    if not isinstance(value, dict):
        return None
    components = value.get("components")
    if not isinstance(components, dict):
        components = {}
    return {
        "last_success_at": value.get("last_success_at")
        if _parse_iso(value.get("last_success_at")) else None,
        "components": {
            str(name): entry
            for name, entry in components.items()
            if isinstance(entry, dict)
        },
    }


def _merge_states(*states: dict | None) -> dict:
    """Union of previous states, latest timestamps winning."""
    merged: dict = {"last_success_at": None, "components": {}}
    for state in states:
        if not state:
            continue
        candidate = _parse_iso(state.get("last_success_at"))
        current = _parse_iso(merged["last_success_at"])
        if candidate and (current is None or candidate > current):
            merged["last_success_at"] = state["last_success_at"]
        for name, entry in state.get("components", {}).items():
            existing = merged["components"].get(name, {})
            candidate = _parse_iso(entry.get("last_success_at"))
            current = _parse_iso(existing.get("last_success_at"))
            if candidate and (current is None or candidate > current):
                existing = {**existing,
                            "last_success_at": entry["last_success_at"]}
            merged["components"][name] = existing
    return merged


def _read_local_state(path: Path) -> dict | None:
    if not path.is_file():
        return None
    return _valid_state(json.loads(path.read_text(encoding="utf-8")))


def _write_local_state(path: Path, state: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(
        json.dumps(state, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    temporary.replace(path)


def _read_remote_state(
    backup_repository: str, token: str | None
) -> dict | None:
    records = list_records(backup_repository, STATE_TAG, token)
    if not records:
        return None
    record = next((r for r in records if r.name == STATE_ASSET), None)
    if record is None:
        return None
    with tempfile.TemporaryDirectory(prefix="morphe-backup-state-") as tmp:
        path = _download_asset(
            backup_repository, STATE_TAG, record, Path(tmp), token
        )
        return _valid_state(json.loads(path.read_text(encoding="utf-8")))


def _write_remote_state(
    backup_repository: str, token: str | None, state: dict
) -> None:
    ensure_draft(
        backup_repository, STATE_TAG, token,
        title="Backup state",
        notes=(
            "Last backup attempt/success record maintained by "
            "scripts/backup_cache_drafts.py (PDCA P-21). "
            "Never publish this draft."
        ),
    )
    with tempfile.TemporaryDirectory(prefix="morphe-backup-state-") as tmp:
        path = Path(tmp) / STATE_ASSET
        path.write_text(
            json.dumps(state, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        _upload_asset(backup_repository, STATE_TAG, path, token)


def _age_days(last_success_at: object, now: datetime) -> float | None:
    parsed = _parse_iso(last_success_at)
    if parsed is None:
        return None
    return (now - parsed).total_seconds() / 86400.0


def _describe_last_success(
    last_success_at: object, now: datetime
) -> str:
    age = _age_days(last_success_at, now)
    if age is None:
        return "none recorded"
    return f"{last_success_at} ({age:.1f} day(s) ago)"


# -- failure issue (dedup + auto-close, exit-node shape) --------------


def _open_backup_issues(
    repository: str, token: str | None
) -> list[int]:
    result = run_gh(
        [
            "gh", "issue", "list", "--repo", repository,
            "--state", "open", "--limit", "100",
            "--search", f'"{ISSUE_TITLE}" in:title',
            "--json", "number,title",
        ],
        token=token,
    )
    if result.returncode != 0:
        raise BackupError(
            "Could not list open issues in "
            f"{repository}: {(result.stderr or '').strip()}"
        )
    try:
        entries = json.loads(result.stdout or "[]")
    except ValueError as error:
        raise BackupError(
            f"Could not parse the issue list for {repository}"
        ) from error
    if not isinstance(entries, list):
        raise BackupError(
            f"Unexpected issue list for {repository}: {entries!r}"
        )
    return [
        int(entry["number"])
        for entry in entries
        if isinstance(entry, dict)
        and entry.get("title") == ISSUE_TITLE
        and str(entry.get("number", "")).isdigit()
    ]


def _gh_issue(
    repository: str, token: str | None, command: list[str],
    *, body: str | None = None,
) -> subprocess.CompletedProcess[str]:
    if body is None:
        return run_gh(command, token=token)
    with tempfile.TemporaryDirectory(prefix="morphe-backup-issue-") as tmp:
        body_file = Path(tmp) / "body.md"
        body_file.write_text(body, encoding="utf-8")
        return run_gh(
            [*command, "--body-file", str(body_file)], token=token
        )


def _file_or_update_issue(
    repository: str, token: str | None, body: str
) -> None:
    """Open the backup issue, or comment on the existing one."""
    existing = _open_backup_issues(repository, token)
    if existing:
        result = _gh_issue(
            repository, token,
            ["gh", "issue", "comment", str(existing[0]),
             "--repo", repository],
            body=body,
        )
        if result.returncode != 0:
            raise BackupError(
                f"Could not update backup issue #{existing[0]} in "
                f"{repository}: {(result.stderr or '').strip()}"
            )
        print(f"Updated backup issue #{existing[0]} in {repository}",
              flush=True)
        return
    # Same label guard as operations.yml: a labeled create against a
    # missing label fails, which would lose the failure report.
    run_gh(
        ["gh", "label", "create", "bug", "--repo", repository,
         "--color", "d73a4a", "--description",
         "Automated failure reports", "--force"],
        token=token,
    )
    result = _gh_issue(
        repository, token,
        ["gh", "issue", "create", "--repo", repository,
         "--title", ISSUE_TITLE, "--label", "bug"],
        body=body,
    )
    if result.returncode != 0:
        _warn("Creating the backup issue with label 'bug' failed; "
              "retrying without a label.")
        result = _gh_issue(
            repository, token,
            ["gh", "issue", "create", "--repo", repository,
             "--title", ISSUE_TITLE],
            body=body,
        )
    if result.returncode != 0:
        raise BackupError(
            f"Could not create the backup issue in {repository}: "
            f"{(result.stderr or '').strip()}"
        )
    print(f"Opened backup issue in {repository}: {ISSUE_TITLE}",
          flush=True)


def _close_backup_issues(
    repository: str, token: str | None, comment: str
) -> None:
    """Close every open backup issue (duplicates included)."""
    for number in _open_backup_issues(repository, token):
        result = run_gh(
            ["gh", "issue", "close", str(number), "--repo", repository,
             "--comment", comment],
            token=token,
        )
        if result.returncode != 0:
            raise BackupError(
                f"Could not close backup issue #{number} in "
                f"{repository}: {(result.stderr or '').strip()}"
            )
        print(f"Closed backup issue #{number} in {repository}",
              flush=True)


def _failure_issue_body(
    *, failed: dict[str, str], succeeded: list[str],
    last_success_at: object, now: datetime,
) -> str:
    lines = [
        "The scheduled repository backup did not complete.",
        "",
        f"- **Failed:** {', '.join(failed) or 'none'}",
        "- **Succeeded (kept, not rolled back):** "
        f"{', '.join(succeeded) or 'none'}",
        "- **Last successful backup:** "
        f"{_describe_last_success(last_success_at, now)}",
        "",
        "Errors:",
        "",
    ]
    lines += [f"- `{name}`: {error}" for name, error in failed.items()]
    lines += [
        "",
        "Check the backup token (PAT expiry), the backup "
        "repository, and whether the code mirror diverged "
        "(non-fast-forward is never forced). Continued failures "
        "update this issue; it closes automatically after a fully "
        "successful backup.",
    ]
    if _run_url():
        lines += ["", f"Workflow run: {_run_url()}"]
    return "\n".join(lines) + "\n"


def _emit_outputs(
    *, status: str, failed: list[str], last_success_at: object,
    stale: bool,
) -> None:
    """Machine-readable result for the workflow (best effort)."""
    output_path = os.getenv("GITHUB_OUTPUT", "").strip()
    if output_path:
        try:
            with open(output_path, "a", encoding="utf-8") as handle:
                handle.write(f"backup_status={status}\n")
                handle.write(
                    f"backup_failed_components={','.join(failed)}\n"
                )
                handle.write(
                    "backup_last_success_at="
                    f"{last_success_at or ''}\n"
                )
                handle.write(
                    f"backup_stale={'true' if stale else 'false'}\n"
                )
        except OSError as error:
            _warn(f"Could not write GITHUB_OUTPUT: {error}")
    summary_path = os.getenv("GITHUB_STEP_SUMMARY", "").strip()
    if summary_path:
        try:
            with open(summary_path, "a", encoding="utf-8") as handle:
                handle.write(
                    "## Repository Backup\n\n"
                    f"- Status: {status}\n"
                    "- Last successful backup: "
                    f"{last_success_at or 'none recorded'}\n"
                    f"- Failed components: {', '.join(failed) or 'none'}\n"
                )
        except OSError as error:
            _warn(f"Could not write GITHUB_STEP_SUMMARY: {error}")


def _tokens() -> tuple[str, str | None]:
    backup_token = (
        os.getenv("BACKUP_REPO_TOKEN") or os.getenv("PAT") or ""
    ).strip()
    home_token = (
        os.getenv("GH_TOKEN") or os.getenv("GITHUB_TOKEN") or ""
    ).strip() or None
    return backup_token, home_token


def _sync_issue(
    args: argparse.Namespace, home_token: str | None, *,
    failed: dict[str, str], succeeded: list[str],
    last_success_at: object, now: datetime, stale_age: float | None,
    recovered_at: str | None,
) -> str | None:
    """File/update or close the issue; return an error or None."""
    if args.no_issue:
        return None
    if not args.repo:
        return "no home repository given, so no issue could be filed"
    if not home_token:
        return ("GH_TOKEN is not set, so the backup issue could "
                "not be filed or closed")
    try:
        if failed:
            _file_or_update_issue(
                args.repo, home_token,
                _failure_issue_body(
                    failed=failed, succeeded=succeeded,
                    last_success_at=last_success_at, now=now,
                ),
            )
        else:
            comment = (
                "Recovered: a fully successful backup completed at "
                f"{recovered_at}."
            )
            if stale_age is not None:
                comment += (
                    " The previous successful backup was "
                    f"{stale_age:.1f} day(s) before that."
                )
            _close_backup_issues(args.repo, home_token, comment)
    except Exception as error:  # surfacing must not fail silently
        return _scrub(error, home_token, args.backup_repo)
    return None


def _backup(args: argparse.Namespace) -> int:
    backup_token, home_token = _tokens()
    now = _now()
    requested: list[str] = []
    if not args.skip_caches:
        requested += [f"cache {tag}" for tag in CACHE_DRAFT_TAGS]
    if not args.skip_code:
        requested.append("code mirror")

    config_errors: list[str] = []
    if not args.backup_repo:
        config_errors.append(
            "BACKUP_REPO is not set; the backup destination is "
            "named only in that secret"
        )
    if not args.repo:
        config_errors.append(
            "No home repository given (--repo or GITHUB_REPOSITORY)"
        )
    if not backup_token:
        config_errors.append(
            "BACKUP_REPO_TOKEN/PAT is not set; cannot back up"
        )
    if not requested:
        config_errors.append(
            "Nothing to back up (--skip-caches and --skip-code); "
            "refusing to report an empty backup as success"
        )
    if config_errors:
        failed = {"configuration": "; ".join(config_errors)}
        for message in config_errors:
            _error(message)
        issue_error = _sync_issue(
            args, home_token, failed=failed, succeeded=[],
            last_success_at=None, now=now, stale_age=None,
            recovered_at=None,
        )
        if issue_error:
            _error(f"Backup issue sync failed: {issue_error}")
        _emit_outputs(
            status="config-error", failed=list(failed),
            last_success_at=None, stale=False,
        )
        return 2

    # Preflight: name an inaccessible repository (and the secret
    # to check) once, instead of failing every component with
    # misleading per-draft errors.  Components that need the
    # unreachable side are skipped; the rest still run, and the
    # failure surfaces through the issue below.
    access_failed: dict[str, str] = {}
    # The destination API is needed for cache mirroring and the
    # remote state; a code-only run against a local git remote
    # override does not touch it.
    dest_api_needed = (
        not args.skip_caches
        or not args.no_remote_state
        or not os.getenv("BACKUP_GIT_REMOTE", "").strip()
    )
    if dest_api_needed:
        try:
            check_repo_access(
                args.backup_repo, backup_token,
                role="backup destination",
            )
        except Exception as error:
            access_failed["backup destination access"] = _scrub(
                error, backup_token, args.backup_repo
            )
            _error(access_failed["backup destination access"])
    home_accessible = True
    if not args.skip_caches:
        try:
            check_repo_access(
                args.repo, home_token, role="home (source)"
            )
        except Exception as error:
            home_accessible = False
            access_failed["home repository access"] = _scrub(
                error, home_token
            )
            _error(access_failed["home repository access"])
    dest_accessible = "backup destination access" not in access_failed

    # Previous state: local file and/or the backup repo's own copy,
    # whichever recorded the later success.
    previous_parts: list[dict | None] = []
    if args.state_file:
        try:
            previous_parts.append(
                _read_local_state(Path(args.state_file))
            )
        except Exception as error:
            _warn(f"Could not read backup state file "
                  f"{args.state_file}: {_scrub(error, backup_token, args.backup_repo)}")
    if not args.no_remote_state and dest_accessible:
        try:
            previous_parts.append(
                _read_remote_state(args.backup_repo, backup_token)
            )
        except Exception as error:
            _warn("Could not read the backup state from "
                  f"backup repository: {_scrub(error, backup_token, args.backup_repo)}")
    previous = _merge_states(*previous_parts)
    previous_success = previous["last_success_at"]
    previous_age = _age_days(previous_success, now)
    stale = (
        previous_age is not None
        and previous_age > args.max_age_days
    )
    if stale:
        _warn(
            "Last successful backup is stale: "
            f"{_describe_last_success(previous_success, now)} "
            f"(limit {args.max_age_days:g} day(s))"
        )

    succeeded: list[str] = []
    failed: dict[str, str] = dict(access_failed)
    if not args.skip_caches and dest_accessible and home_accessible:
        for tag in CACHE_DRAFT_TAGS:
            name = f"cache {tag}"
            try:
                stats = sync_draft(
                    args.repo, args.backup_repo, tag,
                    source_token=home_token, dest_token=backup_token,
                )
                print(
                    f"Cache backup {tag}: {len(stats.copied)} copied, "
                    f"{len(stats.deleted)} deleted, "
                    f"{stats.unchanged} unchanged",
                    flush=True,
                )
                succeeded.append(name)
            except Exception as error:
                # Keep going: the other components still back up,
                # and this failure surfaces below.
                failed[name] = _scrub(error, backup_token, home_token, args.backup_repo)
                _error(f"Cache backup of {tag} failed: {failed[name]}")
    if not args.skip_code and dest_accessible:
        try:
            remote_url = os.getenv("BACKUP_GIT_REMOTE", "").strip() or (
                build_mirror_url(args.backup_repo, backup_token)
            )
            mirror_code(
                Path(args.checkout), remote_url, secret=backup_token
            )
            print(
                f"Code mirror: HEAD pushed to "
                f"backup repository branch {BACKUP_BRANCH}",
                flush=True,
            )
            succeeded.append("code mirror")
        except Exception as error:
            failed["code mirror"] = _scrub(
                error, backup_token, home_token, args.backup_repo
            )
            _error(f"Code mirror failed: {failed['code mirror']}")

    full_success = not failed
    last_success_at = _iso(now) if full_success else previous_success
    components = dict(previous["components"])
    for name in requested:
        entry = dict(components.get(name, {}))
        if name in succeeded:
            entry["last_success_at"] = _iso(now)
            entry["last_error"] = None
        else:
            entry.setdefault("last_success_at", None)
            entry["last_error"] = failed.get(name)
        components[name] = entry
    state = {
        "version": 1,
        "last_attempt_at": _iso(now),
        "last_success_at": last_success_at,
        "last_status": (
            "success" if full_success
            else "partial" if succeeded else "failure"
        ),
        "failed_components": sorted(failed),
        "components": components,
    }
    # Recording the result is part of the backup: if the state
    # cannot be written, freshness is unknown next cycle, so that
    # failure surfaces like any other component failure.
    state_errors: list[str] = []
    if args.state_file:
        try:
            _write_local_state(Path(args.state_file), state)
        except Exception as error:
            state_errors.append(
                f"state file {args.state_file}: "
                f"{_scrub(error, backup_token, args.backup_repo)}"
            )
    if not args.no_remote_state and dest_accessible:
        try:
            _write_remote_state(args.backup_repo, backup_token, state)
        except Exception as error:
            state_errors.append(
                "remote state in backup repository: "
                f"{_scrub(error, backup_token, args.backup_repo)}"
            )
    if state_errors:
        failed["backup state"] = "; ".join(state_errors)
        _error(f"Recording the backup state failed: "
               f"{failed['backup state']}")
        full_success = False

    issue_error = _sync_issue(
        args, home_token, failed=failed, succeeded=succeeded,
        last_success_at=previous_success if failed else last_success_at,
        now=now,
        stale_age=previous_age if stale else None,
        recovered_at=_iso(now) if full_success else None,
    )
    if issue_error:
        _error(f"Backup issue sync failed: {issue_error}")

    status = (
        "success" if full_success
        else "partial" if succeeded else "failure"
    )
    _emit_outputs(
        status=status, failed=sorted(failed),
        last_success_at=last_success_at, stale=stale,
    )
    print(
        f"Backup status: {status}; last successful backup: "
        f"{_describe_last_success(last_success_at, now)}",
        flush=True,
    )
    return 0 if full_success and not issue_error else 1


def _check_freshness(args: argparse.Namespace) -> int:
    """Surface a last success that is too old (or unrecorded)."""
    backup_token, home_token = _tokens()
    now = _now()
    state: dict | None = None
    read_error = ""
    try:
        if args.state_file:
            state = _read_local_state(Path(args.state_file))
            if state is None:
                read_error = (
                    f"no backup state file at {args.state_file}"
                )
        elif backup_token:
            state = _read_remote_state(args.backup_repo, backup_token)
            if state is None:
                read_error = (
                    "no backup state recorded in backup repository"
                )
        else:
            _error("BACKUP_REPO_TOKEN/PAT is not set and no "
                   "--state-file was given; cannot check freshness")
            return 2
    except Exception as error:
        read_error = _scrub(error, backup_token, args.backup_repo)
    last_success_at = state["last_success_at"] if state else None
    age = _age_days(last_success_at, now)
    stale = age is None or age > args.max_age_days
    if not stale:
        print(
            "Backup is fresh: last successful backup "
            f"{_describe_last_success(last_success_at, now)} "
            f"(limit {args.max_age_days:g} day(s))",
            flush=True,
        )
        _emit_outputs(
            status="fresh", failed=[],
            last_success_at=last_success_at, stale=False,
        )
        return 0
    detail = read_error or (
        "last successful backup "
        f"{_describe_last_success(last_success_at, now)}, older "
        f"than the {args.max_age_days:g}-day limit"
    )
    _error(f"Backup is stale: {detail}")
    failed = {"backup freshness": detail}
    issue_error = _sync_issue(
        args, home_token, failed=failed, succeeded=[],
        last_success_at=last_success_at, now=now, stale_age=None,
        recovered_at=None,
    )
    if issue_error:
        _error(f"Backup issue sync failed: {issue_error}")
    _emit_outputs(
        status="stale", failed=list(failed),
        last_success_at=last_success_at, stale=True,
    )
    return 1


def _restore(args: argparse.Namespace) -> int:
    backup_token = (
        os.getenv("BACKUP_REPO_TOKEN") or os.getenv("PAT") or ""
    ).strip()
    home_token = (
        os.getenv("GH_TOKEN") or os.getenv("GITHUB_TOKEN") or ""
    ).strip() or None
    if not args.repo:
        print("::error::--repo or GITHUB_REPOSITORY is required for "
              "restore", flush=True)
        return 2
    if not backup_token:
        print("::error::BACKUP_REPO_TOKEN/PAT is required for restore",
              flush=True)
        return 2
    if not args.backup_repo:
        print("::error::BACKUP_REPO is required for restore",
              flush=True)
        return 2
    try:
        for tag in CACHE_DRAFT_TAGS:
            stats = sync_draft(
                args.backup_repo, args.repo, tag,
                source_token=backup_token, dest_token=home_token,
            )
            print(
                f"Cache restore {tag}: {len(stats.copied)} copied, "
                f"{len(stats.deleted)} deleted, "
                f"{stats.unchanged} unchanged",
                flush=True,
            )
    except Exception as error:  # restore is operator-run: stay loud
        print("::error::Cache restore failed: "
              f"{_scrub(error, backup_token, args.backup_repo)}",
              flush=True)
        return 1
    print(
        "Cache restore complete. To restore the CODE, clone the "
        "backup repository, check out the "
        f"{BACKUP_BRANCH} branch, re-point origin at the new home "
        "repository and push — see SETUP.md, 'Backup and restore'.",
        flush=True,
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Back up the cache drafts and the code to the "
                    "backup repository (R7-B-04)."
    )
    parser.add_argument(
        "--repo",
        default=os.getenv("GITHUB_REPOSITORY", ""),
        help="Home repository (default: $GITHUB_REPOSITORY)",
    )
    parser.add_argument(
        "--backup-repo",
        default=os.getenv("BACKUP_REPO", ""),
        help="Backup repository (default: $BACKUP_REPO; required)",
    )
    parser.add_argument(
        "--checkout",
        default=str(Path(__file__).resolve().parent.parent),
        help="Checkout used as the code-mirror source "
             "(default: this script's repository root)",
    )
    parser.add_argument(
        "--restore",
        action="store_true",
        help="Restore the cache drafts FROM the backup repository "
             "into the home repository (operator action, loud)",
    )
    parser.add_argument("--skip-caches", action="store_true")
    parser.add_argument("--skip-code", action="store_true")
    parser.add_argument(
        "--state-file",
        default=os.getenv("BACKUP_STATE_FILE", ""),
        help="Also write the backup state JSON to this local path "
             "(for the workflow to persist; default: "
             "$BACKUP_STATE_FILE, unset = remote state only)",
    )
    parser.add_argument(
        "--no-remote-state",
        action="store_true",
        help="Do not read/write the state draft in the backup "
             "repository",
    )
    parser.add_argument(
        "--no-issue",
        action="store_true",
        help="Do not open/update/close the failure issue in the "
             "home repository (local runs; exit codes unchanged)",
    )
    parser.add_argument(
        "--max-age-days",
        type=float,
        default=DEFAULT_MAX_AGE_DAYS,
        help="Freshness limit for the last successful backup, in "
             f"days (default: {DEFAULT_MAX_AGE_DAYS:g})",
    )
    parser.add_argument(
        "--check-freshness",
        action="store_true",
        help="Only check the recorded last successful backup "
             "(--state-file, else the backup repository state) "
             "against --max-age-days; stale or unrecorded opens/"
             "updates the failure issue and exits 1",
    )
    args = parser.parse_args(argv)
    if args.restore:
        return _restore(args)
    if args.check_freshness:
        return _check_freshness(args)
    return _backup(args)


if __name__ == "__main__":
    sys.exit(main())
