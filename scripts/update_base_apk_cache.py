"""Upload verified base APK candidates and provenance to a hidden draft Release."""

from __future__ import annotations

import logging
import mimetypes
import os
import time
from pathlib import Path

from github import Auth, Github
from github.GithubException import GithubException

from scripts.save_successful_state import _version_order_key
from src import cache_policy
from src.apk_cache import (
    CACHE_TAG,
    find_release,
    parse_asset_name,
    validate_asset,
)


logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
UPLOAD_DIR = Path(os.getenv("BASE_APK_CACHE_UPLOAD_DIR", "base-apk-cache-in"))
KEEP_PER_PACKAGE = max(1, int(os.getenv("BASE_APK_CACHE_KEEP", "10")))


def should_reupload(existing, path: Path) -> bool:
    """HQ-H-17: dedup by DIGEST, not name alone.

    The asset name embeds the payload sha256 (parse_asset_name);
    a same-named remote asset is a true duplicate only when a
    digest recorded on it (``digest``/``sha256`` attr, when the API
    provides one) matches the local file's actual digest.  A size
    alone is not a digest and is not trusted here.
    """
    # Starter (interrupted upload) or size contradicting the local
    # file is provably not the same bytes: replace it.  Previously
    # "no digest reported" kept a starter asset forever, blocking
    # the good upload under the same name.
    if isinstance(getattr(existing, "state", None), str) and existing.state != "uploaded":
        return True
    remote_size = getattr(existing, "size", None)
    if isinstance(remote_size, int) and remote_size != path.stat().st_size:
        return True
    remote_digest = getattr(existing, "digest", None) or getattr(existing, "sha256", None)
    if not remote_digest: return False
    import hashlib
    local = hashlib.sha256(path.read_bytes()).hexdigest()
    return str(remote_digest).removeprefix("sha256:").lower() != local
def verify_upload(release, path: Path) -> bool:
    """Post-upload verification against a fresh listing.

    State must be uploaded (a starter left by an interrupted
    transfer is not a cached asset), size must match, and the
    server digest, when reported, must equal the local sha256.
    """
    import hashlib

    for asset in release.get_assets():
        if asset.name == path.name:
            if isinstance(getattr(asset, "state", None), str) and asset.state != "uploaded":
                return False
            if getattr(asset, "size", None) not in (None, path.stat().st_size):
                return False
            digest = str(getattr(asset, "digest", "") or "")
            if digest.startswith("sha256:"):
                local = hashlib.sha256(path.read_bytes()).hexdigest()
                return digest[7:].lower() == local
            return True
    return False
def upload_with_retry(release, path: Path) -> None:
    content_type = mimetypes.guess_type(path.name)[0] or "application/octet-stream"
    for attempt in range(1, 4):
        try:
            release.upload_asset(
                str(path),
                label=path.name,
                content_type=content_type,
                name=path.name,
            )
            return
        except GithubException as e:
            # Permanent cap rejection (2026-12-11 job-log archive):
            # fail fast instead of retrying a full release.
            detail = str(e).lower()
            if "file_count" in detail or "file count" in detail:
                raise
            if attempt == 3:
                raise
            time.sleep(5 * attempt)


def _origin_sidecar(path: Path) -> Path:
    return path.with_name(path.name + ".origin.json")


def orphan_sidecars(asset_names: set[str]) -> list[str]:
    """Origin sidecars whose APK is absent from the release (W2-26).

    Sidecars are grouped and pruned only via their APK; once the APK
    is gone the sidecar was structurally exempt from every prune and
    stayed forever.  An orphan is provably dead weight, so it can be
    pruned on sight.
    """
    return sorted(
        name
        for name in asset_names
        if name.endswith(".origin.json")
        and name[: -len(".origin.json")] not in asset_names
    )


def unaccounted_assets(assets) -> list[tuple[str, int]]:
    """(name, size) of release assets the cache policy cannot see.

    Assets whose names do not parse as cache assets (and are not
    origin sidecars) belong to no version group, so the prune never
    touches them (W2-26).  They are NOT deleted automatically —
    their semantics are unknown — but they are now accounted and
    logged on every run instead of being invisible.
    """
    unaccounted: list[tuple[str, int]] = []
    for asset in assets:
        name = str(getattr(asset, "name", "") or "")
        if not name or name.endswith(".origin.json"):
            continue
        if parse_asset_name(name) is not None:
            continue
        size = getattr(asset, "size", 0)
        unaccounted.append((name, size if isinstance(size, int) and size >= 0 else 0))
    return sorted(unaccounted)


def _upload_candidates() -> list[Path]:
    """Return validated APK cache assets plus their optional origin sidecars."""
    candidates: list[Path] = []
    for path in UPLOAD_DIR.rglob("*") if UPLOAD_DIR.exists() else ():
        if not path.is_file() or path.name.endswith(".origin.json"):
            continue
        if not validate_asset(path):
            continue
        candidates.append(path)
        sidecar = _origin_sidecar(path)
        if sidecar.is_file():
            candidates.append(sidecar)
    return candidates


def newest_by_owner(groups) -> dict[str, cache_policy.VersionGroup]:
    """Newest group per owner (R7-B-09).

    Newest means newest by version order, not by upload timestamp —
    a re-staged old version must not become the protected "newest"
    set.  ``group.order`` (max asset timestamp) is only the tiebreak
    within equal versions.
    """
    newest: dict[str, cache_policy.VersionGroup] = {}
    for group in groups:
        current = newest.get(group.owner)
        if current is None or cache_policy.group_sort_key(
            group
        ) > cache_policy.group_sort_key(current):
            newest[group.owner] = group
    return newest


def main() -> None:
    if not cache_policy.validate_cache_tag(CACHE_TAG):
        raise ValueError(
            f"base APK cache tag {CACHE_TAG!r} violates the cache "
            "key naming standard (W2-46)"
        )
    token = os.environ["GITHUB_TOKEN"]
    repository = os.environ["GITHUB_REPOSITORY"]
    repo = Github(auth=Auth.Token(token)).get_repo(repository)
    release = find_release(repo)
    if release is None:
        release = repo.create_git_release(
            tag=CACHE_TAG,
            name="Automated base APK cache",
            message=(
                "Workflow-managed original APK cache. This draft release is "
                "intentionally hidden and must not be published manually."
            ),
            draft=True,
            prerelease=False,
        )
        logging.info("Created draft APK cache release %s", CACHE_TAG)

    # Sweep provably-poisoned entries first: starter assets
    # (interrupted uploads) and assets whose server digest
    # contradicts the sha256 embedded in their name.  Left in
    # place they block the good upload under the same name and are
    # re-downloaded/re-rejected by every restore leg.
    for asset in list(release.get_assets()):
        parsed = parse_asset_name(asset.name)
        digest = str(getattr(asset, "digest", "") or "")
        poisoned = (
            isinstance(getattr(asset, "state", None), str)
            and asset.state != "uploaded"
        ) or (
            parsed
            and digest.startswith("sha256:")
            and digest[7:].lower() != parsed[2]
        )
        if poisoned:
            logging.warning(
                "Deleting poisoned cache asset %s (state=%s)",
                asset.name,
                getattr(asset, "state", "?"),
            )
            asset.delete_asset()

    existing = {asset.name: asset for asset in release.get_assets()}
    for path in _upload_candidates():
        if path.name in existing:
            if not should_reupload(existing[path.name], path):
                logging.info("Already cached: %s", path.name); continue
            logging.warning("Cached %s has wrong size; replacing (HQ-H-17)", path.name)
            existing[path.name].delete_asset()
        upload_with_retry(release, path)
        if not verify_upload(release, path):
            # Never leave an unverified asset in the cache: delete
            # it and retry once; a second failure leaves the entry
            # absent (fresh download next run), not corrupt.
            logging.error(
                "Post-upload verification failed for %s; deleting "
                "and retrying once",
                path.name,
            )
            for asset in release.get_assets():
                if asset.name == path.name:
                    asset.delete_asset()
            upload_with_retry(release, path)
            if not verify_upload(release, path):
                logging.error(
                    "Post-upload verification failed again for %s; "
                    "removing it from the cache",
                    path.name,
                )
                for asset in release.get_assets():
                    if asset.name == path.name:
                        asset.delete_asset()
                continue
        logging.info("Uploaded APK cache asset: %s", path.name)

    # Bound storage growth under the shared cache policy (W2-46):
    # per-package version groups are pruned by
    # cache_policy.plan_version_prune — the newest version of each
    # package is protected as its newest complete set, versions
    # beyond the keep cap go oldest-first, and the optional total
    # size cap (BASE_APK_CACHE_MAX_BYTES) evicts further superseded
    # versions.  Origin sidecars follow their APK.
    #
    # "Newest" is a VERSION-order statement, not a clock statement
    # (R7-B-09 / C3-14): a group's rank is
    # ``(_version_order_key(version), newest asset timestamp)`` —
    # the version order key decides, the upload timestamp only
    # breaks ties between spellings of the same version.  Ranking by
    # timestamp alone (the pre-R7 behaviour) let a re-staged old
    # build outrank — and be protected over — the true newest
    # version.
    assets = list(release.get_assets())
    asset_by_name = {asset.name: asset for asset in assets}

    def _asset_size(asset) -> int:
        size = getattr(asset, "size", 0)
        return size if isinstance(size, int) and size >= 0 else 0

    accounting = cache_policy.account_sizes(
        [(asset.name, _asset_size(asset)) for asset in assets],
        lambda name: (parse_asset_name(name) or (None,))[0],
    )
    logging.info(
        "Base APK cache footprint before prune: %d asset(s), %d byte(s)",
        accounting["count"],
        accounting["total_bytes"],
    )

    # W2-26: orphan sidecars (their APK is gone) are pruned on
    # sight; unparseable assets are accounted loudly — they remain
    # exempt from automatic deletion, but no longer invisible.
    for name in orphan_sidecars(set(asset_by_name)):
        asset_by_name[name].delete_asset()
        del asset_by_name[name]
        logging.info("Pruned orphan origin sidecar: %s", name)
    assets = [asset for name, asset in asset_by_name.items()]
    unaccounted = unaccounted_assets(assets)
    if unaccounted:
        logging.warning(
            "Base APK cache holds %d unaccounted asset(s), %d byte(s), "
            "outside every prune group: %s",
            len(unaccounted),
            sum(size for _, size in unaccounted),
            ", ".join(name for name, _ in unaccounted),
        )

    grouped: dict[tuple[str, str], cache_policy.VersionGroup] = {}
    for asset in assets:
        if asset.name.endswith(".origin.json"):
            continue
        parsed = parse_asset_name(asset.name)
        if not parsed:
            continue
        package, version = parsed[0], parsed[1]
        group = grouped.setdefault(
            (package, version),
            cache_policy.VersionGroup(owner=package, version=version, order=0.0),
        )
        stamp = asset.created_at or asset.updated_at
        if stamp is not None:
            # group.order is the timestamp tiebreak inside group_sort_key
            # (R7-B-09); the version order dominates there.
            group.order = max(group.order, stamp.timestamp())
        group.names.append(asset.name)
        group.size += _asset_size(asset)
        sidecar = asset_by_name.get(asset.name + ".origin.json")
        if sidecar is not None and sidecar.name not in group.names:
            group.names.append(sidecar.name)
            group.size += _asset_size(sidecar)
    # HQ-M-24: no unconditional complete=True — a group is complete
    # only if every asset in it parsed and carries bytes.
    newest_by_package = newest_by_owner(grouped.values())
    for group in newest_by_package.values():
        group.complete = bool(group.names) and group.size > 0
    # HQ-M-24: unparseable assets get bounded retention (30d), then prune.
    import time as _time
    for asset in list(assets):
        if parse_asset_name(asset.name) is not None or asset.name.endswith(".origin.json"): continue
        stamp = asset.created_at or asset.updated_at
        if stamp is not None and cache_policy.unparseable_retention_expired(_time.time()-stamp.timestamp()):
            logging.warning("Pruning unparseable asset past bounded retention: %s", asset.name)
            asset.delete_asset()

    policy = cache_policy.CACHE_DRAFTS["base-apk"]
    doomed = cache_policy.plan_version_prune(
        list(grouped.values()),
        keep_versions=KEEP_PER_PACKAGE,
        max_total_bytes=policy.max_bytes(),
    )
    for name in doomed:
        asset = asset_by_name.get(name)
        if asset is None:
            continue
        asset.delete_asset()
        logging.info("Pruned cache asset under policy: %s", name)
    if doomed:
        logging.info("Pruned %d base APK cache asset(s) under policy", len(doomed))


if __name__ == "__main__":
    main()
