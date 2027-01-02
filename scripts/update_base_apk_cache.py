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
    SAFE_ASSET_NAME_RE,
    find_release,
    parse_asset_name,
    validate_asset,
)


logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
UPLOAD_DIR = Path(os.getenv("BASE_APK_CACHE_UPLOAD_DIR", "base-apk-cache-in"))
# Efficiency audit 2027-01-02: keep 3 versions per package, not 10.
# The cache hit the 800-asset cap (31.51 GB); 10 kept versions per
# package meant cap eviction, not policy, decided what survived.
# 3 still leaves the newest plus two fallbacks for the cache-first
# hybrid path, and frees headroom so eviction is rare and ordered.
KEEP_PER_PACKAGE = max(1, int(os.getenv("BASE_APK_CACHE_KEEP", "3")))


def should_reupload(existing, path: Path) -> bool:
    """HQ-H-17: dedup by DIGEST, not name alone.

    The asset name embeds the payload sha256 (parse_asset_name;
    v4 names carry its first 128 bits);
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
def _asset_matches_upload(asset, path: Path) -> bool:
    """One listed asset vs the local file it should hold.

    State must be uploaded (a starter left by an interrupted
    transfer is not a cached asset), size must match, and the
    server digest, when reported, must equal the local sha256.
    """
    import hashlib

    if isinstance(getattr(asset, "state", None), str) and asset.state != "uploaded":
        return False
    if getattr(asset, "size", None) not in (None, path.stat().st_size):
        return False
    digest = str(getattr(asset, "digest", "") or "")
    if digest.startswith("sha256:"):
        local = hashlib.sha256(path.read_bytes()).hexdigest()
        return digest[7:].lower() == local
    return True


def verify_uploads(release, paths) -> tuple[set[str], list]:
    """Post-upload verification of a whole batch in ONE listing.

    PDCA reaudit2 (P-15): verifying each candidate with its own
    ``get_assets()`` walk paged the whole cache release per
    candidate -- up to ~8 pages x 184 candidates (APK + sidecar
    for 92 legs) ~= 1,472 API calls, all outside the dispatch
    budget model.  One fresh listing now verifies every uploaded
    candidate; the listing itself is returned so the caller can
    reuse it as the current asset snapshot (deleting failures
    from it, pruning against it) instead of listing again.

    Returns ``(verified_names, assets)``: a candidate whose name
    is absent from the listing, or whose listed asset fails
    ``_asset_matches_upload``, is NOT verified (fail-closed,
    exactly as the per-candidate walk behaved).
    """
    assets = list(release.get_assets())
    by_name = {asset.name: asset for asset in assets}
    verified = {
        path.name
        for path in paths
        if path.name in by_name and _asset_matches_upload(by_name[path.name], path)
    }
    return verified, assets


def verify_upload(release, path: Path) -> bool:
    """Single-candidate form of ``verify_uploads`` (one listing)."""
    verified, _assets = verify_uploads(release, [path])
    return path.name in verified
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
        if not SAFE_ASSET_NAME_RE.fullmatch(path.name):
            # GitHub renames asset filenames outside [A-Za-z0-9._-]
            # on upload (legacy v4 "~" escapes, run 49570066169):
            # the listing then holds a different name, verification
            # fails, and the retry hits 422 already_exists.  Skip
            # such a stale staged file instead of uploading it;
            # the next stage() writes a safe v5 name.
            logging.warning(
                "Skipping cache candidate with GitHub-unsafe name: %s",
                path.name,
            )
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



def prune_cache_assets(release, *, incoming_assets: int = 0, assets=None) -> int:
    """Prune the cache draft under the shared policy; return deletions.

    PDCA P-22: this runs BEFORE upload (with ``incoming_assets``
    reserving room for the files about to be added) as well as
    after.  Pruning only after upload meant a cache at the
    1,000-asset release limit failed every upload with file_count
    422 before the prune could free space.  The asset-count cap
    (cache_policy default 800) keeps headroom below that limit.

    ``assets`` is an optional caller-owned listing snapshot
    (PDCA reaudit2, P-15): when given, no fresh ``get_assets()``
    walk is spent, and the snapshot is kept current in place --
    every asset this prune deletes is removed from it, so the
    caller can keep using it as the release's asset list.
    """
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
    snapshot = assets
    if snapshot is None:
        snapshot = list(release.get_assets())
    assets = list(snapshot)
    asset_by_name = {asset.name: asset for asset in assets}
    deleted_names: set[str] = set()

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
        deleted_names.add(name)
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
            deleted_names.add(asset.name)
            asset_by_name.pop(asset.name, None)

    policy = cache_policy.CACHE_DRAFTS["base-apk"]
    doomed = cache_policy.plan_version_prune(
        list(grouped.values()),
        keep_versions=KEEP_PER_PACKAGE,
        max_total_bytes=policy.max_bytes(),
        max_total_assets=max(0, policy.max_assets() - incoming_assets),
        unowned_assets=len(unaccounted),
    )
    for name in doomed:
        asset = asset_by_name.get(name)
        if asset is None:
            continue
        asset.delete_asset()
        deleted_names.add(name)
        logging.info("Pruned cache asset under policy: %s", name)
    if doomed:
        logging.info("Pruned %d base APK cache asset(s) under policy", len(doomed))
    # Keep a caller-owned snapshot current (see docstring).
    snapshot[:] = [
        asset for asset in snapshot if asset.name not in deleted_names
    ]
    remaining = len(asset_by_name) - len(
        [name for name in doomed if name in asset_by_name]
    )
    cap = policy.max_assets()
    if cap and remaining + incoming_assets > cap:
        logging.warning(
            "Base APK cache still holds %d asset(s) (+%d incoming) over "
            "the %d asset cap; only protected newest versions remain",
            remaining, incoming_assets, cap,
        )
    return len(doomed)

def _verify_batch(release, uploaded: dict[str, Path], *, retry: bool) -> list:
    """Verify a batch of uploads against ONE fresh listing.

    Never leave an unverified asset in the cache: failures are
    deleted (from the verification listing itself, no extra walk)
    and, when ``retry``, re-uploaded once and re-verified against
    one more listing; a second failure leaves the entry absent
    (fresh download next run), not corrupt.  Returns the latest
    listing snapshot, kept current, for the caller's final prune.
    """
    verified, snapshot = verify_uploads(release, uploaded.values())
    failed = [path for name, path in uploaded.items() if name not in verified]
    if failed:
        by_name = {asset.name: asset for asset in snapshot}
        for path in failed:
            logging.error(
                "Post-upload verification failed for %s; deleting%s",
                path.name,
                " and retrying once" if retry else "",
            )
            asset = by_name.get(path.name)
            if asset is not None:
                asset.delete_asset()
        failed_names = {path.name for path in failed}
        snapshot = [a for a in snapshot if a.name not in failed_names]
        if retry:
            retried: dict[str, Path] = {}
            for path in failed:
                upload_with_retry(release, path)
                retried[path.name] = path
            verified_again, snapshot = verify_uploads(
                release, retried.values()
            )
            by_name = {asset.name: asset for asset in snapshot}
            still_failed = []
            for name, path in retried.items():
                if name in verified_again:
                    verified.add(name)
                else:
                    still_failed.append(name)
                    logging.error(
                        "Post-upload verification failed again for %s; "
                        "removing it from the cache",
                        name,
                    )
                    asset = by_name.get(name)
                    if asset is not None:
                        asset.delete_asset()
            snapshot = [a for a in snapshot if a.name not in still_failed]
    for name in uploaded:
        if name in verified:
            logging.info("Uploaded APK cache asset: %s", name)
    return snapshot


def main() -> None:
    if not cache_policy.validate_cache_tag(CACHE_TAG):
        raise ValueError(
            f"base APK cache tag {CACHE_TAG!r} violates the cache "
            "key naming standard (W2-46)"
        )
    token = os.environ["GITHUB_TOKEN"]
    repository = os.environ["GITHUB_REPOSITORY"]
    repo = Github(auth=Auth.Token(token), per_page=100).get_repo(repository)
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

    # One listing snapshot serves the poison sweep, the existing
    # map, both prunes and (via verify_uploads) verification.
    # PDCA reaudit2 (P-15): this used to walk get_assets() five
    # times plus once per uploaded candidate -- at the 800-asset
    # cap that is ~40 + up to ~1,472 API calls outside the budget
    # model.  The snapshot is kept current in place as assets are
    # deleted; uploads replace it with the verification listing.
    # The workflow-level concurrency group serializes cache
    # writers across runs, so no other writer invalidates it.
    snapshot = list(release.get_assets())

    # Sweep provably-poisoned entries first: starter assets
    # (interrupted uploads) and assets whose server digest
    # contradicts the sha256 embedded in their name.  Left in
    # place they block the good upload under the same name and are
    # re-downloaded/re-rejected by every restore leg.
    for asset in list(snapshot):
        parsed = parse_asset_name(asset.name)
        digest = str(getattr(asset, "digest", "") or "")
        poisoned = (
            isinstance(getattr(asset, "state", None), str)
            and asset.state != "uploaded"
        ) or (
            parsed
            and digest.startswith("sha256:")
            # v4 names embed only the first 128 bits of the digest.
            and not digest[7:].lower().startswith(parsed[2])
        )
        if poisoned:
            logging.warning(
                "Deleting poisoned cache asset %s (state=%s)",
                asset.name,
                getattr(asset, "state", "?"),
            )
            asset.delete_asset()
            snapshot.remove(asset)

    existing = {asset.name: asset for asset in snapshot}
    candidates = _upload_candidates()
    # PDCA P-22: make room before uploading (see prune_cache_assets).
    prune_cache_assets(
        release,
        incoming_assets=sum(1 for path in candidates if path.name not in existing),
        assets=snapshot,
    )
    existing = {asset.name: asset for asset in snapshot}
    uploaded: dict[str, Path] = {}
    try:
        for path in candidates:
            if path.name in existing:
                if not should_reupload(existing[path.name], path):
                    logging.info("Already cached: %s", path.name); continue
                logging.warning("Cached %s has wrong size; replacing (HQ-H-17)", path.name)
                existing[path.name].delete_asset()
                snapshot.remove(existing[path.name])
                del existing[path.name]
            upload_with_retry(release, path)
            uploaded[path.name] = path
    except BaseException:
        # Do not leave this batch unverified in the cache just
        # because a later candidate failed to upload: verify what
        # landed, delete what does not verify, then propagate.
        if uploaded:
            try:
                _verify_batch(release, uploaded, retry=False)
            except Exception as verify_error:  # noqa: BLE001
                logging.error(
                    "Verification of the partial upload batch also "
                    "failed: %s",
                    verify_error,
                )
        raise
    if uploaded:
        snapshot = _verify_batch(release, uploaded, retry=True)

    prune_cache_assets(release, assets=snapshot)


if __name__ == "__main__":
    main()
