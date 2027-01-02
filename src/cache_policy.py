"""Cache-draft quota and key policy (W2-46 / C7-10).

Durable state lives in three never-published draft releases used
as caches: the base-APK cache, the patch-bundle cache and the
job-log archive.  Until now each owner script invented its own
tag, growth bound and accounting — or none.  This module is the
single policy source:

- **Key naming standard**: every cache draft tag matches
  ``<name>-v<N>[-<qualifier>...]`` — a lowercase kebab-case name, an
  explicit ``-v<N>`` contract version, and optional qualifier
  segments.  ``validate_cache_tag`` enforces it; the registry below
  pins the three live tags.
- **Size accounting**: ``account_sizes`` totals asset bytes per
  draft and per owner key, so the staging/verify scripts can log
  (and bound) the footprint instead of discovering saturation from
  a census after the fact.
- **Prune rule**: ``plan_version_prune`` decides evictions for
  versioned asset groups.  The newest *complete* version of every
  owner key is protected — it is never evicted, mirroring the
  W1-11 bundle guard — versions beyond the per-owner keep cap are
  evicted oldest-first, and if the total still exceeds the
  (configurable) size cap, further superseded versions are evicted
  oldest-first until the cap is met or only protected versions
  remain.

Caps are configurable by environment: ``<PREFIX>_KEEP_VERSIONS``,
``<PREFIX>_MAX_ASSETS`` and ``<PREFIX>_MAX_BYTES`` (prefix per
registry entry; a max of 0 means unbounded).

PDCA P-22: every cache draft also has a default asset-count cap.
GitHub rejects uploads to a release holding 1,000 assets
(``file_count`` 422; the job-log archive hit it on 2026-12-11), and
the base-APK cache's former keep-10-per-package rule alone allowed
80 packages x 10 versions x (APK + origin sidecar) = 1,600 assets
(keep is 3 since the 2027-01-02 efficiency audit).
The default cap of 800 (the job-log archive's proven value) keeps
headroom below the hard limit; prune runs before upload so a full
cache sheds its oldest superseded versions instead of failing the
upload.  ``MAX_BYTES`` stays opt-in (default 0): release assets are
not Actions-cache quota, no measured byte budget exists, and the
asset-count cap binds first in every observed saturation.
"""

from __future__ import annotations

import logging
import os
import re
from dataclasses import dataclass, field
from typing import Callable

CACHE_TAG_RE = re.compile(r"^[a-z][a-z0-9]*(?:-[a-z0-9]+)*-v\d+(?:-[a-z0-9]+)*$")


def validate_cache_tag(tag: str) -> bool:
    """True when ``tag`` follows the cache key naming standard."""
    return isinstance(tag, str) and CACHE_TAG_RE.fullmatch(tag) is not None


# --- Version ordering (R7-B-09) -------------------------------------------
# Prune order used to be the newest upload timestamp, so a re-staged
# old version became "newest" and the semantically newest version
# could be evicted past the keep cap.  Order is now the version
# order first, timestamp only as the tiebreak within equal versions.
#
# This key is a deliberate duplicate of
# ``scripts/save_successful_state.py::_version_order_key`` (same
# semantics, same fixtures): that module cannot be imported from
# ``src`` without a layering cycle (it imports ``src`` lazily and
# ``scripts`` has no package), and a third divergent implementation
# is worse than two copies kept in agreement.  The agreement is
# enforced by tests/test_r7b4_remediation.py, which asserts both keys
# agree on a shared fixture list — change one and the test fails
# until the other follows.

_PRERELEASE_MARKERS = (
    "dev",
    "alpha",
    "beta",
    "rc",
    "pre",
    "preview",
    "snapshot",
    "nightly",
)

# Tokens that decorate a version name without changing the version:
# ABI spellings and the word "release".
_VERSION_DECORATIONS = (
    "arm64_v8a",
    "armeabi_v7a",
    "armeabi",
    "arm64",
    "arm",
    "x86_64",
    "x86",
    "release",
)

_PRERELEASE_TOKEN_RE = re.compile(
    r"(?:" + "|".join(_PRERELEASE_MARKERS) + r")\d*"
)


def _clean_suffix_tokens(segment: str) -> list[str]:
    """Tokenise a version suffix on separator boundaries."""
    folded = re.sub(r"[-.+]", "_", segment.casefold())
    for token in _VERSION_DECORATIONS:
        folded = re.sub(rf"(?<![a-z0-9]){token}(?![a-z0-9])", " ", folded)
    return [part for part in re.split(r"[_\s]+", folded) if part]


def _suffix_analysis(rest: str) -> tuple[bool, tuple[int, ...]]:
    """Return ``(is_prerelease, suffix_numbers)`` for a version suffix."""
    all_tokens = _clean_suffix_tokens(rest)
    main_tokens = _clean_suffix_tokens(rest.split("+", 1)[0])
    is_prerelease = any(
        _PRERELEASE_TOKEN_RE.fullmatch(token) for token in all_tokens
    )
    suffix_numbers = tuple(
        int(digits) for token in main_tokens for digits in re.findall(r"\d+", token)
    )
    return is_prerelease, suffix_numbers


def _pad_core(core: tuple[int, ...]) -> tuple[int, ...]:
    """Pad a version core with trailing zeros to a fixed width."""
    return core + (0,) * max(0, 8 - len(core))


def version_order_key(value: str) -> tuple:
    """Order canonical version names (see the note above).

    The leading dotted-numeric core compares numerically; a suffix
    carrying a prerelease marker sorts below the bare release with
    the same core; other suffix digits break ties within the same
    prerelease class; decoration tokens (ABI spellings) contribute
    nothing; the raw string is only the final tiebreak.  A version
    with no leading dotted core falls back to every digit run in the
    string as the core.
    """
    text = str(value).strip()
    core_match = re.match(r"[vV]?(\d+(?:\.\d+)*)", text)
    if core_match:
        core = tuple(int(part) for part in core_match.group(1).split("."))
        rest = text[core_match.end():]
    else:
        core = tuple(int(part) for part in re.findall(r"\d+", text))
        rest = ""
    is_prerelease, suffix_numbers = _suffix_analysis(rest)
    return (
        _pad_core(core),
        0 if is_prerelease else 1,
        suffix_numbers,
        -len(text),
        text,
    )


@dataclass(frozen=True)
class CacheDraft:
    """One registered cache draft and its policy knobs."""

    key: str
    tag: str
    env_prefix: str
    default_keep_versions: int
    description: str = ""
    # PDCA P-22: default asset-count cap (see module docstring).
    default_max_assets: int = 800

    def keep_versions(self) -> int:
        raw = os.getenv(f"{self.env_prefix}_KEEP_VERSIONS")
        if raw is not None:
            try:
                return max(1, int(raw))
            except ValueError as error:
                logging.warning(
                    "cache_policy: ignoring non-integer %s_KEEP_VERSIONS=%r (%s); using default %d",
                    self.env_prefix, raw, error, self.default_keep_versions,
                )
        return self.default_keep_versions

    def max_assets(self) -> int:
        raw = os.getenv(f"{self.env_prefix}_MAX_ASSETS")
        if raw is not None:
            try:
                return max(0, int(raw))
            except ValueError as error:
                logging.warning(
                    "cache_policy: ignoring non-integer %s_MAX_ASSETS=%r (%s); using default %d",
                    self.env_prefix, raw, error, self.default_max_assets,
                )
        return self.default_max_assets

    def max_bytes(self) -> int:
        raw = os.getenv(f"{self.env_prefix}_MAX_BYTES")
        if raw is not None:
            try:
                return max(0, int(raw))
            except ValueError as error:
                logging.warning(
                    "cache_policy: ignoring non-integer %s_MAX_BYTES=%r (%s); using 0 (no cap)",
                    self.env_prefix, raw, error,
                )
        return 0


# The three live cache drafts.  Tags are the owners' canonical
# constants (src.cache_contract.CACHE_CONTRACT_TAG,
# src.patch_bundle_cache.CACHE_TAG, scripts.archive_job_logs
# .ARCHIVE_TAG); they are repeated here as the registry of record
# and cross-checked by the tests so the two cannot drift apart.
CACHE_DRAFTS: dict[str, CacheDraft] = {
    "base-apk": CacheDraft(
        key="base-apk",
        tag="base-apk-cache-v4-ja-jp-px9a-split",
        env_prefix="BASE_APK_CACHE",
        default_keep_versions=3,
        description="Original APK inputs, keyed by package+version+sha256.",
    ),
    "patch-bundle": CacheDraft(
        key="patch-bundle",
        tag="patch-bundle-cache-v1",
        env_prefix="PATCH_BUNDLE_CACHE",
        default_keep_versions=1,
        description="Patch bundle files, keyed by source+tag with manifest.",
    ),
    "job-log": CacheDraft(
        key="job-log",
        tag="job-log-archive-v1",
        env_prefix="JOB_LOG_ARCHIVE",
        default_keep_versions=1,
        description="Per-job log evidence bundles, pruned by age instead.",
    ),
}


@dataclass(eq=False)
class VersionGroup:
    """All assets belonging to one (owner, version)."""

    owner: str
    version: str
    # Timestamp tiebreak within equal versions (newest asset upload);
    # the version order dominates via group_sort_key (R7-B-09).
    order: float
    names: list[str] = field(default_factory=list)
    size: int = 0
    complete: bool = False


def group_sort_key(group: VersionGroup) -> tuple:
    """Prune rank: version order first, upload timestamp second.

    Larger is newer.  An old version re-staged with a fresh timestamp
    must not outrank the semantically newest version (R7-B-09).
    """
    return (version_order_key(group.version), group.order)


def account_sizes(
    assets: list[tuple[str, int]],
    owner_of: Callable[[str], "str | None"],
) -> dict:
    """Total asset bytes overall and per owner key.

    ``assets`` are ``(name, size)`` pairs; ``owner_of(name)`` maps
    an asset name to its owner key (or None for unowned assets).
    """
    by_owner: dict[str, dict] = {}
    total = 0
    for name, size in assets:
        total += size
        owner = owner_of(name) or "(unowned)"
        entry = by_owner.setdefault(owner, {"bytes": 0, "assets": 0})
        entry["bytes"] += size
        entry["assets"] += 1
    return {"total_bytes": total, "count": len(assets), "by_owner": by_owner}


def plan_version_prune(
    groups: list[VersionGroup],
    *,
    keep_versions: int,
    max_total_bytes: int = 0,
    max_total_assets: int = 0,
    unowned_assets: int = 0,
) -> list[str]:
    """Asset names to evict under the prune rule (see module docstring).

    Pure and deterministic: owners are independent for the keep
    cap; the size and asset-count caps then evict the globally
    oldest unprotected superseded versions first.  ``unowned_assets``
    counts release assets outside every group (they consume the
    1,000-asset release limit too, P-22).  Protected newest-complete
    versions are never evicted, so a cap can remain exceeded when
    only protected versions are left; callers log that state.
    """
    by_owner: dict[str, list[VersionGroup]] = {}
    for group in groups:
        by_owner.setdefault(group.owner, []).append(group)

    evict: list[VersionGroup] = []
    protected: set[int] = set()
    for owner_groups in by_owner.values():
        ordered = sorted(owner_groups, key=group_sort_key, reverse=True)
        complete = [group for group in ordered if group.complete]
        if complete:
            protected.add(id(complete[0]))
        for group in ordered[max(1, keep_versions):]:
            if id(group) not in protected:
                evict.append(group)

    if max_total_bytes > 0 or max_total_assets > 0:
        remaining_bytes = sum(
            group.size for group in groups if group not in evict
        )
        remaining_assets = unowned_assets + sum(
            len(group.names) for group in groups if group not in evict
        )

        def _over_cap() -> bool:
            return (
                (max_total_bytes > 0 and remaining_bytes > max_total_bytes)
                or (
                    max_total_assets > 0
                    and remaining_assets > max_total_assets
                )
            )

        if _over_cap():
            candidates = sorted(
                (
                    group
                    for group in groups
                    if group not in evict and id(group) not in protected
                ),
                key=group_sort_key,
            )
            for group in candidates:
                if not _over_cap():
                    break
                evict.append(group)
                remaining_bytes -= group.size
                remaining_assets -= len(group.names)

    return sorted(name for group in evict for name in group.names)


def content_refcounts(entries: dict) -> dict[str, int]:
    """Refcount per canonical asset in a content manifest (dedup).

    ``entries`` maps logical asset name -> {"sha256", "size",
    "asset"} (src.patch_bundle_cache.parse_content_manifest).
    """
    counts: dict[str, int] = {}
    for entry in entries.values():
        asset = entry.get("asset") if isinstance(entry, dict) else None
        if isinstance(asset, str) and asset:
            counts[asset] = counts.get(asset, 0) + 1
    return counts


def protected_content_assets(entries: dict) -> set[str]:
    """Canonical assets prune must never delete.

    An asset referenced by a logical key other than itself, or by
    more than one logical key, is the only stored copy of those
    bytes: evicting it (old-tag, intra-tag, or asset-cap prune)
    would break every referencing bundle while their manifests
    still assert the digest.  It becomes prunable only when a
    rebuilt manifest no longer references it (refcount zero).
    """
    protected: set[str] = set()
    counts = content_refcounts(entries)
    for logical, entry in entries.items():
        if not isinstance(entry, dict):
            continue
        asset = entry.get("asset")
        if isinstance(asset, str) and asset and (
            asset != logical or counts.get(asset, 0) > 1
        ):
            protected.add(asset)
    return protected


# --- HQ-C2 additions -------------------------------------------------------
PROVIDER_PRIORITY = ("google-play", "github", "apkmirror", "uptodown", "apkpure", "aptoide", "apkcombo", "fdroid", "aurora")
def provider_rank(profile_or_provider: str | None) -> int:
    """HQ-M-22: provider-aware rank (lower=better), not SHA lexicographic."""
    text = str(profile_or_provider or "").casefold()
    for i, name in enumerate(PROVIDER_PRIORITY):
        if name in text: return i
    return len(PROVIDER_PRIORITY)
def is_expired(age_seconds: float, *, max_age_seconds: float) -> bool:
    """HQ-H-16: stale entries expire by policy."""
    return max_age_seconds >= 0 and age_seconds > max_age_seconds
def unparseable_retention_expired(age_seconds: float, *, retention_seconds: float = 30*86400) -> bool:
    """HQ-M-24: unparseable assets get bounded retention, then surface/prune."""
    return age_seconds > retention_seconds
