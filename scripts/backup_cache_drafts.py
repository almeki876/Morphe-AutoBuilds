#!/usr/bin/env python3
"""Back up the cache drafts AND the code to a second account's repo.

R7-B-04 (third-party audit, round 7): the two durable cache drafts
(``base-apk-cache-v4-ja-jp-px9a-split`` and ``patch-bundle-cache-v1``)
live only in this repository.  If the owning account is lost — this
account was suspended once already — every cached base APK and patch
bundle is lost with it, and sources whose upstream has since died
become unbuildable forever.

Owner ruling (2026-12-10): the backup destination is a PRIVATE
repository on a DIFFERENT account — ``OkiAir914/Morphe-AutoBuilds``,
the existing backup repo — and the code is backed up too
("コードもバックアップ").

What this script does, at the every-two-days operations cadence only:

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

Fail-soft by design: in backup mode ANY failure (missing token,
backup repo unreachable, non-fast-forward, ...) is reported as a
``::warning::`` and the script still exits 0.  A backup failure must
never fail a build or an operations run.  ``--restore`` is the
opposite: it is an operator-run recovery action, so failures are
loud and exit non-zero.

Authentication: home-repo operations use the ambient ``GH_TOKEN``
(the workflow passes ``github.token``); backup-repo operations use
``BACKUP_REPO_TOKEN`` (the workflow passes ``secrets.PAT``).  The
token is handed to ``gh``/``git`` through the environment or the
remote URL built in memory only — it is never printed, and error
messages are scrubbed of it before logging.

Stdlib only, and no ``src`` imports: the two cache tags below are
repeated from ``src/cache_policy.py`` (the registry of record) and
cross-checked against it by the tests, so the two cannot drift.
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_BACKUP_REPO = "OkiAir914/Morphe-AutoBuilds"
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


def run_gh(
    command: list[str], *, token: str | None, timeout: float = 300
) -> subprocess.CompletedProcess[str]:
    """Run one `gh` command with an explicit token (module-level seam
    so the tests can substitute a fake `gh`)."""
    env = dict(os.environ)
    if token:
        env["GH_TOKEN"] = token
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
    env = dict(os.environ)
    if token:
        env["GH_TOKEN"] = token
    with destination.open("wb") as handle:
        return subprocess.run(
            command, check=False, stdout=handle,
            stderr=subprocess.PIPE, text=True,
            timeout=timeout, env=env,
        )


def run_git(
    command: list[str], *, cwd: Path
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        command, check=False, text=True, capture_output=True,
        timeout=600, cwd=str(cwd),
    )


def _release_id(repository: str, tag: str, token: str | None) -> str | None:
    """Numeric REST id of a release, or None when it does not exist.

    The releases mirrored here are DRAFTS, and the by-tag endpoint
    answers 404 for drafts even when they exist — so a by-tag
    "not found" is re-checked against the releases list, where
    drafts are visible.  Only a tag absent from the list too is
    genuinely missing.  A failed list lookup degrades to None: the
    caller's create/re-check flow then fails loudly on its own
    instead of the mirror silently treating a live cache draft as
    absent.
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
    try:
        result = run_gh(
            [
                "gh", "api", "--paginate",
                f"repos/{repository}/releases?per_page=100",
                "--jq", ".[] | [.id, .tag_name] | @tsv",
            ],
            token=token,
        )
    except Exception:  # noqa: BLE001 - degrade to "not found" above
        return None
    if result.returncode != 0:
        return None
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


def ensure_draft(repository: str, tag: str, token: str | None) -> None:
    """Create the mirror draft in the destination repo when absent."""
    if _release_id(repository, tag, token) is not None:
        return
    result = run_gh(
        [
            "gh", "release", "create", tag,
            "--repo", repository,
            "--draft",
            "--title", f"Cache backup mirror: {tag}",
            "--notes",
            "Mirror of the same-named cache draft in the primary "
            "repository, maintained by scripts/backup_cache_drafts.py "
            "(R7-B-04). Never publish this draft.",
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


def _download_asset(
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

        actual = hashlib.sha256(partial.read_bytes()).hexdigest()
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


def _upload_asset(
    repository: str, tag: str, path: Path, token: str | None
) -> None:
    result = run_gh(
        [
            "gh", "release", "upload", tag, str(path),
            "--repo", repository,
            "--clobber",
        ],
        token=token, timeout=TRANSFER_TIMEOUT_SECONDS,
    )
    if result.returncode != 0:
        raise BackupError(
            f"Could not upload asset {path.name} to {tag} in "
            f"{repository}: {(result.stderr or '').strip()}"
        )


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
    return stats


def build_mirror_url(backup_repository: str, token: str) -> str:
    return f"https://x-access-token:{token}@github.com/{backup_repository}.git"


def mirror_code(
    repo_root: Path, remote_url: str, *, branch: str = BACKUP_BRANCH,
    secret: str = "",
) -> None:
    """Push HEAD to the backup branch, fast-forward only.

    No --force, ever: the backup branch is this repository's own
    history chain, so a rejected push means the histories diverged
    and a human must look.  The token embedded in the URL is scrubbed
    from any error text before it can reach a log.
    """
    result = run_git(
        ["git", "push", remote_url, f"HEAD:refs/heads/{branch}"],
        cwd=repo_root,
    )
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip()
        if secret:
            detail = detail.replace(secret, "***")
        raise BackupError(f"Code mirror push failed: {detail}")


def _warn(message: str) -> None:
    print(f"::warning::{message}", flush=True)


def _backup(args: argparse.Namespace) -> int:
    backup_token = (
        os.getenv("BACKUP_REPO_TOKEN") or os.getenv("PAT") or ""
    ).strip()
    home_token = (
        os.getenv("GH_TOKEN") or os.getenv("GITHUB_TOKEN") or ""
    ).strip() or None
    if not args.repo:
        _warn("No home repository given (--repo or GITHUB_REPOSITORY); "
              "skipping backup")
        return 0
    if not backup_token:
        _warn("BACKUP_REPO_TOKEN/PAT is not set; skipping backup to "
              f"{args.backup_repo}")
        return 0
    if not args.skip_caches:
        for tag in CACHE_DRAFT_TAGS:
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
            except Exception as error:  # fail-soft: never fail the run
                _warn(f"Cache backup of {tag} failed: {error}")
    if not args.skip_code:
        try:
            remote_url = os.getenv("BACKUP_GIT_REMOTE", "").strip() or (
                build_mirror_url(args.backup_repo, backup_token)
            )
            mirror_code(
                Path(args.checkout), remote_url, secret=backup_token
            )
            print(
                f"Code mirror: HEAD pushed to "
                f"{args.backup_repo} branch {BACKUP_BRANCH}",
                flush=True,
            )
        except Exception as error:  # fail-soft: never fail the run
            _warn(f"Code mirror failed: {error}")
    return 0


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
        print(f"::error::Cache restore failed: {error}", flush=True)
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
        default=os.getenv("BACKUP_REPO", DEFAULT_BACKUP_REPO),
        help=f"Backup repository (default: {DEFAULT_BACKUP_REPO})",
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
    args = parser.parse_args(argv)
    if args.restore:
        return _restore(args)
    return _backup(args)


if __name__ == "__main__":
    sys.exit(main())
