"""Durable, integrity-checked cache for original APK inputs."""

from __future__ import annotations

import base64
import hashlib
import logging
import os
import re
import shutil
import subprocess
import zipfile
from pathlib import Path

from github import Auth, Github
from github.GithubException import GithubException, UnknownObjectException
from src.apk_language import (
    JapaneseResourceStatus,
    contains_japanese,  # compatibility for existing integrations that patch this symbol
    inspect_japanese_resources,
)

# RC-E E-CACHE-3: one canonical cache tag. The contract constant is the
# single source of truth; previously this module's default
# (base-apk-cache-v4-ja-verified), the workflow's v2 strings and the
# contract tag named three different namespaces for the same state.
from src.apk_validation import abi_satisfied
from src.cache_contract import CACHE_CONTRACT_TAG

CACHE_TAG = os.getenv("BASE_APK_CACHE_TAG", CACHE_CONTRACT_TAG)
CACHE_DIR = Path(os.getenv("BASE_APK_CACHE_DIR", "base-apk-cache-out"))
# HQ-C-04: the asset-name suffix group accepts any suffix token, not
# just the historical {.apk,.apkm,.apks,.xapk,.zip} set -- staging
# preserves the payload's original suffix (see stage()), and the
# asset contract must still parse such names.
_ASSET_RE = re.compile(
    r"^baseapk-v2--p_([A-Za-z0-9_-]+)--v_([A-Za-z0-9_-]+)"
    r"--([0-9a-f]{64})--dp_([A-Za-z0-9_-]+)(\.[A-Za-z0-9]+)$",
    re.IGNORECASE,
)
_REMOTE_MISSES: set[tuple] = set()
# HQ-M-51 / HQ-M-50 (speed batch): the remote asset listing for one
# (repository, tag) is the same for every restore() call in a process,
# and a remote miss is a fact about the release, not about the caller.
# The old code re-fetched the release (get_repo + get_release, plus a
# full get_releases() scan when the tag was missing) and re-ran
# `gh release download` once per (candidate version x platform) call --
# up to 5 candidates in download_apks._restore_cached_candidate plus
# one _restore_cached per platform attempt in download_platform.
# _RELEASE_ASSETS memoizes the listing per process; the miss-memo file
# below carries name-determined misses across the three leg processes
# (Primary/Japan/Rescue) that share one runner and one GITHUB_RUN_ID.
_RELEASE_ASSETS: dict[tuple[str, str], list[tuple[str, str]] | None] = {}
_RELEASE_LOOKUP_FAILED = object()
_MISS_MEMO_VERSION = 1
_MISS_MEMO_MAX_ENTRIES = 5000
_REJECTIONS_FILE = "cache-rejections.json"
def _miss_key(package, version, arch=None, repository=None):
    return (package, version, arch or "", repository or CACHE_TAG)


def _run_id() -> str:
    return os.getenv("GITHUB_RUN_ID", "")


def _miss_memo_path() -> Path:
    override = os.getenv("BASE_APK_CACHE_MISS_MEMO")
    if override:
        return Path(override)
    workspace = os.getenv("GITHUB_WORKSPACE") or "."
    return Path(workspace) / ".base-apk-cache-misses.json"


def _read_miss_memo() -> dict:
    """Run-scoped remote-miss memo entries, or {} when unusable.

    Only entries recorded under the current GITHUB_RUN_ID are trusted.
    Without a run id (local runs) there is no run scope, so the file is
    never read: a stale memo from an earlier local run must not skip a
    lookup after the remote cache was populated.
    """
    run_id = _run_id()
    if not run_id:
        return {}
    try:
        import json as _j
        data = _j.loads(_miss_memo_path().read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}  # first run of the day: no memo yet, nothing lost
    except (OSError, ValueError) as error:
        # A present-but-unreadable memo forgets every recorded miss;
        # say so instead of silently re-checking known-empty remotes.
        logging.warning("APK cache miss memo unreadable (%s); treating as empty", error)
        return {}
    if not isinstance(data, dict) or data.get("version") != _MISS_MEMO_VERSION:
        return {}
    if data.get("run_id") != run_id:
        return {}
    entries = data.get("entries")
    return entries if isinstance(entries, dict) else {}


def _miss_memo_hit(key: str) -> bool:
    return key in _read_miss_memo()


def _miss_memo_key(package, version, arch, repository, tag) -> str:
    return "\0".join(("k", repository or "", tag or "", package, version, arch or ""))


def _release_miss_memo_key(repository, tag) -> str:
    return "\0".join(("r", repository or "", tag or ""))


def _record_remote_miss(key: str) -> None:
    """Persist a name-determined remote miss for the rest of this run.

    Best-effort and run-scoped: the remote release gains no assets
    mid-run (uploads happen only in update-base-apk-cache, after the
    download legs), so a miss recorded by the Primary leg stays true
    for the Japan/Rescue legs on the same runner. Only name-determined
    outcomes are recorded (no such asset / no usable asset / no such
    release); a download that failed on bytes is NOT recorded, so a
    later leg still retries it.
    """
    run_id = _run_id()
    if not run_id:
        return
    try:
        import json as _j
        import time as _t
        path = _miss_memo_path()
        entries = _read_miss_memo()
        if key not in entries:
            entries[key] = {"recorded_at": _t.time()}
        if len(entries) > _MISS_MEMO_MAX_ENTRIES:
            def _recorded_at(item):
                value = item[1]
                return value.get("recorded_at", 0) if isinstance(value, dict) else 0
            entries = dict(sorted(entries.items(), key=_recorded_at)[-_MISS_MEMO_MAX_ENTRIES:])
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(f".{path.name}.part")
        tmp.write_text(_j.dumps({"version": _MISS_MEMO_VERSION, "run_id": run_id, "entries": entries}, indent=2) + "\n", encoding="utf-8")
        tmp.replace(path)
    except OSError as error:
        logging.warning("APK cache could not persist miss memo %s: %s", path, error)


def _remote_assets(repository: str, tag: str, token: str):
    """(name, url) pairs of one cache release, fetched at most once per process.

    Returns None when the release does not exist (a successful lookup:
    memoized in-process and, by the caller, in the run memo) and
    _RELEASE_LOOKUP_FAILED when the API call itself failed (never
    memoized: a transient failure must not pose as a miss).
    """
    cache_key = (repository, tag)
    if cache_key in _RELEASE_ASSETS:
        return _RELEASE_ASSETS[cache_key]
    try:
        release = find_release(Github(auth=Auth.Token(token)).get_repo(repository))
        if release is None:
            _RELEASE_ASSETS[cache_key] = None
            return None
        assets = []
        for asset in release.get_assets():
            # Starter = interrupted upload, incomplete by definition;
            # a digest contradicting the sha256 embedded in the asset
            # name is provably corrupt stored bytes.  Neither may
            # restore; both are recorded so the update job's sweep
            # (and later legs) know the entry is poisoned.
            if isinstance(getattr(asset, "state", None), str) and asset.state != "uploaded":
                logging.warning(
                    "APK cache ignoring incomplete (starter) asset %s",
                    asset.name,
                )
                record_rejection(asset.name, "starter-asset")
                continue
            parsed = parse_asset_name(asset.name)
            digest = str(getattr(asset, "digest", "") or "")
            if parsed and digest.startswith("sha256:") and digest[7:].lower() != parsed[2]:
                logging.warning(
                    "APK cache ignoring digest-mismatched asset %s",
                    asset.name,
                )
                record_rejection(asset.name, "digest-mismatch")
                continue
            if not getattr(asset, "size", 1):
                record_rejection(asset.name, "empty-asset")
                continue
            assets.append((asset.name, asset.url))
    except GithubException as error:
        logging.warning("APK cache release listing failed; using providers: %s", error)
        return _RELEASE_LOOKUP_FAILED
    except Exception as error:
        logging.warning("APK cache release listing failed unexpectedly; using providers: %s", error)
        return _RELEASE_LOOKUP_FAILED
    _RELEASE_ASSETS[cache_key] = assets
    return assets


def _name_usable(name: str, *, arch: str | None, rejected: set[str]) -> bool:
    """Name-only usability: the cheap necessary conditions of _usable_candidate.

    No bytes are read here, so this can filter a whole release listing
    before any download. The payload-ABI and SHA checks still run in
    _usable_candidate after the chosen asset arrives.
    """
    if not parse_asset_name(name):
        return False
    if name in rejected:
        return False
    if arch and arch != "universal":
        staged_arch = _profile_arch(_asset_profile(name))
        if not staged_arch or staged_arch != arch:
            return False
    return True
def _rejections_path(): return CACHE_DIR / _REJECTIONS_FILE
def load_rejections() -> dict:
    try:
        import json as _j; d=_j.loads(_rejections_path().read_text(encoding="utf-8")); return d if isinstance(d, dict) else {}
    except FileNotFoundError:
        return {}  # no rejections recorded yet
    except Exception as error:
        # A corrupt rejections file must not silently forget every
        # recorded rejection (HQ-H-16 would re-download known-bad
        # assets on every build with no trace of why).
        logging.warning("APK cache rejections file unreadable (%s); treating as empty", error)
        return {}
def record_rejection(asset_name: str, reason: str, package: str = "", version: str = "") -> None:
    """HQ-H-16: persist rejection (name+reason) so it is not re-downloaded every build."""
    try:
        import json as _j, time as _t
        CACHE_DIR.mkdir(parents=True, exist_ok=True)
        data = load_rejections(); data[asset_name] = {"reason": str(reason), "package": package, "version": version, "recorded_at": _t.time()}
        tmp = _rejections_path().with_name(".cache-rejections.json.part"); tmp.write_text(_j.dumps(data, indent=2)+"\n", encoding="utf-8"); tmp.replace(_rejections_path())
    except OSError as error:
        logging.warning("APK cache could not persist rejection for %s: %s", asset_name, error)
def is_rejected(asset_name: str) -> bool: return asset_name in load_rejections()
def _max_age_seconds() -> float:
    # Expiry is opt-in by policy env; unset means no age eviction (local
    # staging mtimes are not a trustworthy freshness signal by default).
    raw = os.getenv("BASE_APK_CACHE_MAX_AGE_DAYS")
    if not raw: return float("inf")
    try: return float(raw)*86400
    except ValueError: return float("inf")
GENERIC_PROFILE = "generic-v1"


def _enabled() -> bool:
    return os.getenv("BASE_APK_CACHE", "true").lower() not in {"0", "false", "no", "off"}


def _encode(value: str) -> str:
    return base64.urlsafe_b64encode(value.encode("utf-8")).decode("ascii").rstrip("=")


def _decode(value: str) -> str:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4)).decode("utf-8")


def delivery_profile(provider: str, arch: str | None = None) -> str:
    """Identify the provider without making provider choice a language gate.

    When ``arch`` is known it is encoded in the profile: the cache key is
    otherwise only (package, version), so an armeabi-v7a download staged
    for one target could silently be restored for an arm64 build (and
    vice versa). Profiles staged before arch keying carry no arch
    segment and are treated as arch-unknown on restore.
    """
    normalized = re.sub(r"[^A-Za-z0-9_-]+", "-", provider.strip().lower()).strip("-")
    profile = f"{normalized or 'unknown'}"
    if arch and arch != "universal":
        profile += f"-{re.sub(r'[^A-Za-z0-9_-]+', '-', arch.strip().lower()).strip('-')}"
    return f"{profile}-{GENERIC_PROFILE}"


def _profile_arch(profile: str | None) -> str | None:
    """Extract the arch a staged profile was keyed with, if it has one."""
    if not profile:
        return None
    for arch in ("arm64-v8a", "armeabi-v7a"):
        if f"-{arch}-" in f"-{profile}-":
            return arch
    return None


def parse_asset_name(name: str) -> tuple[str, str, str, str] | None:
    match = _ASSET_RE.fullmatch(name)
    if not match:
        return None
    try:
        package = _decode(match.group(1))
        version = _decode(match.group(2))
    except (ValueError, UnicodeDecodeError):
        return None
    return package, version, match.group(3).lower(), match.group(5).lower()


def _asset_profile(name: str) -> str | None:
    match = _ASSET_RE.fullmatch(name)
    return match.group(4) if match else None


def _asset_prefix(package: str, version: str) -> str:
    return f"baseapk-v2--p_{_encode(package)}--v_{_encode(version)}--"


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _validate(path: Path, expected_sha256: str | None = None) -> bool:
    try:
        if not path.is_file() or path.stat().st_size <= 0 or not zipfile.is_zipfile(path):
            return False
        with zipfile.ZipFile(path) as archive:
            names = {name.replace("\\", "/").lstrip("/") for name in archive.namelist()}
            # 2026-12-11: the central directory alone does not prove
            # the payload: a truncated/corrupt entry passed while
            # its name/hash claim looked fine.  CRC-check every
            # entry; corrupt bytes never restore or stage.
            bad_entry = archive.testzip()
            if bad_entry is not None:
                logging.warning(
                    "APK cache rejected corrupt archive %s (bad entry %s)",
                    path,
                    bad_entry,
                )
                return False
        is_apk = "AndroidManifest.xml" in names
        is_split_container = any(name.casefold().endswith(".apk") for name in names)
        if not is_apk and not is_split_container:
            logging.warning("APK cache rejected non-APK archive: %s", path)
            return False
        if expected_sha256 and _sha256(path) != expected_sha256:
            logging.warning("APK cache SHA-256 mismatch: %s", path)
            return False
        return True
    except (OSError, zipfile.BadZipFile) as error:
        logging.warning("APK cache validation failed for %s: %s", path, error)
        return False


def _content_suffix(path: Path) -> str:
    """Suffix describing the payload's actual content (HQ-C-04).

    Used only when the original filename carries no suffix at all:
    a root ``AndroidManifest.xml`` is a plain APK (``.apk``); nested
    modules with no root manifest are a split container (``.apks``).
    """
    try:
        with zipfile.ZipFile(path) as archive:
            names = {
                name.replace("\\", "/").lstrip("/")
                for name in archive.namelist()
            }
    except (OSError, zipfile.BadZipFile):
        return ".apk"
    return ".apk" if "AndroidManifest.xml" in names else ".apks"


def _contains_japanese(path: Path) -> bool:
    """Real Japanese-resources gate for the cache (RC-E E-CACHE-4 / RC-C C-A8).

    Previously this logged and returned ``True`` unconditionally, so the
    ``ja-verified`` cache contract was fail-open at both stage and restore.
    Now only a positively PRESENT inspection passes; ABSENT and UNVERIFIED
    are rejected (the container inspection already examines nested modules,
    so a container is judged on its actual contents).
    """
    inspection = inspect_japanese_resources(path)
    if inspection.status is not JapaneseResourceStatus.PRESENT:
        logging.warning(
            "⚠️  Japanese resources: %s; rejecting cache asset: %s (%s)",
            inspection.status.value,
            path,
            inspection.detail,
        )
        return False
    return True


def validate_asset(path: Path) -> bool:
    parsed = parse_asset_name(path.name)
    return bool(parsed and _validate(path, parsed[2]))


def is_valid_apk_archive(path: Path) -> bool:
    """Validate provider output as a structurally sound APK archive."""
    return _validate(path)


def find_release(repo, tag: str = CACHE_TAG):
    try:
        return repo.get_release(tag)
    except UnknownObjectException:
        for release in repo.get_releases():
            if release.tag_name == tag:
                return release
    return None


def _download_with_gh(repository: str, tag: str, pattern: str) -> list[Path]:
    # HQ-M-50: `pattern` is the exact asset name to fetch, not a
    # per-version prefix -- the old prefix* form downloaded every
    # provider-profile variant of a version and validated each after
    # the bytes arrived. Callers now name-filter first and fetch one
    # asset at a time.
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    environment = os.environ.copy()
    token = environment.get("GITHUB_TOKEN") or environment.get("GH_TOKEN")
    if token:
        environment["GH_TOKEN"] = token
    try:
        result = subprocess.run(
            ["gh", "release", "download", tag, "--repo", repository, "--pattern", pattern,
             "--clobber", "--dir", str(CACHE_DIR)],
            capture_output=True, text=True, env=environment, check=False, timeout=300,
        )
    except OSError as error:
        logging.warning("gh release download could not start: %s", error)
        return []
    if result.returncode:
        logging.warning("gh release download failed (exit %d): %s", result.returncode, result.stderr.strip())
        return []
    return sorted(CACHE_DIR.glob(pattern))


def _copy_for_build(source: Path, app_name: str, version: str) -> Path:
    # HQ-C-04: keep the staged asset's suffix; only a suffix-less
    # source gets a (content-derived) one. Downstream dispatch is
    # content-based, so the preserved name cannot misjudge the file.
    suffix = source.suffix.lower() or _content_suffix(source)
    safe_app = re.sub(r"[^A-Za-z0-9._-]+", "-", app_name).strip("-") or "app"
    safe_version = re.sub(r"[^A-Za-z0-9._-]+", "-", version).strip("-") or "unknown"
    target = Path(f"cached-{safe_app}-v{safe_version}{suffix}")
    temporary = target.with_name(f".{target.name}.part")
    shutil.copy2(source, temporary)
    temporary.replace(target)
    return target


def _candidate_sort_key_name(name: str):
    # HQ-M-22: provider-aware winner first, name only as tiebreak.
    from src.cache_policy import provider_rank
    return (provider_rank(_asset_profile(name)), name)


def _candidate_sort_key(path: Path):
    return _candidate_sort_key_name(path.name)
def _candidate_sort_key_legacy(path: Path) -> str:
    # RC-E E-CACHE-1: the winner among same-(package, version) candidates
    # used to be newest LOCAL mtime — runner- and download-order-dependent,
    # so the same request could restore different bytes on different runs.
    # The asset name embeds the payload SHA-256, so ordering by name is a
    # deterministic, run-independent tie-break.
    return path.name


def _payload_abis(path: Path) -> set[str]:
    """Native-library ABIs actually present in the archive payload.

    Reads ``lib/<abi>/`` entries from the archive itself. An empty set
    means the payload carries no native libraries (arch-neutral) or is
    a split container whose members live one level down; neither
    contradicts an arch claim.
    """
    try:
        with zipfile.ZipFile(path) as archive:
            abis: set[str] = set()
            for name in archive.namelist():
                parts = name.replace("\\", "/").split("/")
                if len(parts) >= 2 and parts[0] == "lib" and parts[1]:
                    abis.add(parts[1])
            return abis
    except (OSError, zipfile.BadZipFile):
        return set()


def _usable_candidate(
    path: Path, *, arch: str | None = None, prevalidated: bool = False
) -> bool:
    if not parse_asset_name(path.name):
        return False
    if is_rejected(path.name):
        logging.warning("APK cache skipped %s: recorded rejection", path.name); return False
    try:
        import time as _t
        from src.cache_policy import is_expired
        if is_expired(_t.time()-path.stat().st_mtime, max_age_seconds=_max_age_seconds()):
            logging.warning("APK cache skipped %s: stale (expired by policy)", path.name); return False
    except OSError as error:
        logging.warning("APK cache skipped %s: could not stat staged file: %s", path.name, error); return False
    staged_arch = _profile_arch(_asset_profile(path.name))
    if arch and arch != "universal" and not staged_arch:
        # RC-C C-A9: arch-unknown (pre-keying) assets used to be restored
        # for ANY target arch; the downstream ABI gate only catches files
        # whose native libs are exclusively wrong-arch. Fail closed: an
        # asset that cannot prove its arch does not serve a specific-arch
        # request.
        logging.warning(
            "APK cache skipped %s: arch unknown, requested %s",
            path.name,
            arch,
        )
        return False
    if arch and arch != "universal" and staged_arch and staged_arch != arch:
        logging.warning(
            "APK cache skipped %s: staged for %s, requested %s",
            path.name,
            staged_arch,
            arch,
        )
        return False
    # RC-D E3: the name is only a claim. A payload whose native
    # libraries contradict the claimed arch (staged profile, else the
    # requested arch) is not usable for that arch, however the asset
    # was named -- the mismatch otherwise surfaces only at the far
    # downstream ABI gate, after the cache has reported a hit.
    claimed_arch = staged_arch or (
        arch if arch and arch != "universal" else None
    )
    if claimed_arch:
        payload_abis = _payload_abis(path)
        # W1-26: share the gate's ABI rule (``abi_satisfied``) so legacy
        # armeabi libraries satisfy an armeabi-v7a claim here too,
        # instead of this check contradicting the downstream gate.
        if payload_abis and not abi_satisfied(payload_abis, claimed_arch):
            logging.warning(
                "APK cache skipped %s: payload ABIs %s contradict "
                "claimed arch %s",
                path.name,
                sorted(payload_abis),
                claimed_arch,
            )
            return False
    return True if prevalidated else validate_asset(path)


def restore(
    package: str,
    version: str,
    app_name: str,
    *,
    arch: str | None = None,
) -> Path | None:
    """Restore an exact, integrity-checked cache asset."""
    if not _enabled() or not package or not version:
        return None
    prefix = _asset_prefix(package, version)
    if CACHE_DIR.exists():
        for candidate in sorted(CACHE_DIR.glob(f"{prefix}*"), key=_candidate_sort_key):
            if not validate_asset(candidate):
                # Provably corrupt local bytes: delete instead of
                # leaving poison in the staging dir to be re-checked
                # (and potentially re-uploaded) on every later run.
                logging.warning(
                    "APK cache deleting corrupt staged asset %s",
                    candidate.name,
                )
                record_rejection(candidate.name, "corrupt-local", package, version)
                candidate.unlink(missing_ok=True)
                continue
            if _usable_candidate(candidate, arch=arch, prevalidated=True):
                restored = _copy_for_build(candidate, app_name, version)
                logging.info("📦 APK cache hit (local): %s %s profile=%s", package, version, _asset_profile(candidate.name))
                return restored

    repository = os.getenv("BASE_APK_CACHE_REPOSITORY") or os.getenv("GITHUB_REPOSITORY")
    key = _miss_key(package, version, arch, repository)
    if key in _REMOTE_MISSES:
        return None
    memo_key = _miss_memo_key(package, version, arch, repository, CACHE_TAG)
    if _miss_memo_hit(memo_key):
        _REMOTE_MISSES.add(key)
        return None
    release_memo_key = _release_miss_memo_key(repository, CACHE_TAG)
    if _miss_memo_hit(release_memo_key):
        _REMOTE_MISSES.add(key)
        return None
    token = os.getenv("GITHUB_TOKEN")
    if not token or not repository:
        _REMOTE_MISSES.add(key)
        return None

    # HQ-M-51: one release listing per process, name-filtered before any
    # byte moves. The old code paid get_repo + get_release (+ a full
    # get_releases() scan when the tag was missing) + a `gh release
    # download` of every prefix match, once per candidate version and
    # once per platform attempt -- on a full run with moved versions
    # that was all miss cost, repeated ~5x per leg-process and 3x per
    # leg (Primary/Japan/Rescue). A miss is now decided from the
    # listing alone, and a hit downloads only the best-ranked asset.
    listing = _remote_assets(repository, CACHE_TAG, token)
    if listing is _RELEASE_LOOKUP_FAILED:
        _REMOTE_MISSES.add(key)
        return None
    if listing is None:
        _REMOTE_MISSES.add(key)
        _record_remote_miss(release_memo_key)
        return None
    rejected = set(load_rejections())
    prefix_matches = [item for item in listing if item[0].startswith(prefix)]
    matches = [
        item for item in prefix_matches
        if _name_usable(item[0], arch=arch, rejected=rejected)
    ]
    if not matches:
        # Name-determined miss: no asset for this version at all, or
        # every such asset is unusable by name (wrong arch/profile or
        # recorded rejection). No bytes are fetched; record it for the
        # rest of this run so the Japan/Rescue legs skip the lookup.
        _REMOTE_MISSES.add(key)
        _record_remote_miss(memo_key)
        return None
    for name, url in sorted(matches, key=lambda item: _candidate_sort_key_name(item[0])):
        candidate = None
        via_api = False
        downloaded = _download_with_gh(repository, CACHE_TAG, name)
        if downloaded:
            candidate = downloaded[0]
        else:
            try:
                from src.downloader import download_resource
                candidate = download_resource(
                    url,
                    name=name,
                    headers={
                        "Accept": "application/octet-stream",
                        "Authorization": f"Bearer {token}",
                        "X-GitHub-Api-Version": "2022-11-28",
                    },
                )
                via_api = True
            except Exception as error:
                logging.warning("APK cache asset download failed: %s", error)
                continue
        if not _usable_candidate(candidate, arch=arch):
            # Byte-corrupt downloads are never usable for any arch:
            # drop them instead of leaving poisoned bytes in the
            # local staging dir to be re-hashed on every later
            # restore. A gh download that is a valid archive for
            # another arch stays staged (another leg may use it); an
            # API download is a temp file outside the cache dir and
            # is always removed.
            if not validate_asset(candidate) or via_api:
                candidate.unlink(missing_ok=True)
            continue
        restored = _copy_for_build(candidate, app_name, version)
        if via_api:
            # HQ-M-50 (population timing): a hit fetched over the API
            # used to vanish with its temp file, so the next leg
            # re-downloaded the same bytes. Stage the validated bytes
            # locally under their asset name so the Japan/Rescue
            # legs hit the local dir with no network.
            try:
                CACHE_DIR.mkdir(parents=True, exist_ok=True)
                staged = CACHE_DIR / name
                if not staged.exists():
                    shutil.copy2(candidate, staged)
            except OSError as error:
                logging.warning("APK cache could not stage %s locally: %s", name, error)
            candidate.unlink(missing_ok=True)
        logging.info("📦 APK cache hit (GitHub): %s %s profile=%s", package, version, _asset_profile(name))
        return restored
    # Every matching asset downloaded but none usable (bytes-level
    # failure): do NOT disk-memoize -- a later leg retries the
    # download, which may succeed after a transient truncation.
    _REMOTE_MISSES.add(key)
    return None


def evict(package: str, version: str, reason: str = 'gate-rejected') -> int:
    """Remove locally staged assets for one (package, version) key.

    Used when a gate rejects a cache-restored file: without eviction
    the same poisoned asset would be restored again on every later
    build and fail identically forever. Only the local staging
    directory is cleaned (remote release assets are immutable from
    here); a rejected remote asset is still re-checked -- and
    re-rejected -- by the caller's gate on each restore, so the
    build can always fall through to a fresh provider download.
    Returns the number of files removed.
    """
    if not package or not version or not CACHE_DIR.exists():
        return 0
    prefix = _asset_prefix(package, version)
    removed = 0
    for candidate in CACHE_DIR.glob(f"{prefix}*"):
        if candidate.is_file():
            record_rejection(candidate.name, reason, package, version)
            candidate.unlink(missing_ok=True)
            removed += 1
    if removed:
        logging.warning(
            "🗑️  Evicted %d poisoned APK cache asset(s) for %s %s",
            removed,
            package,
            version,
        )
    # 2026-12-11: local eviction alone left the poisoned remote
    # asset in the draft, re-downloaded and re-rejected every run.
    # Best-effort remote deletion; failure never fails the build
    # (the recorded rejection still blocks restore locally, and the
    # update job sweeps digest-mismatched/starter assets).
    token = os.getenv("GITHUB_TOKEN")
    repository = os.getenv("BASE_APK_CACHE_REPOSITORY") or os.getenv(
        "GITHUB_REPOSITORY"
    )
    if token and repository:
        try:
            release = find_release(
                Github(auth=Auth.Token(token)).get_repo(repository)
            )
            if release is not None:
                for asset in release.get_assets():
                    if asset.name.startswith(prefix):
                        record_rejection(
                            asset.name, reason, package, version
                        )
                        asset.delete_asset()
                        removed += 1
                        logging.warning(
                            "🗑️  Deleted poisoned remote APK cache "
                            "asset %s",
                            asset.name,
                        )
        except Exception as error:
            logging.warning(
                "APK cache remote eviction failed for %s %s: %s",
                package,
                version,
                error,
            )
    return removed


def stage(
    path: Path,
    package: str,
    version: str,
    provider: str,
    *,
    arch: str | None = None,
) -> Path | None:
    """Stage an integrity-checked provider APK."""
    if not _enabled() or not package or not version or not _validate(path):
        return None
    digest = _sha256(path)
    # HQ-C-04: never force-rename an unknown suffix to ".apk" -- that
    # manufactured names claiming a container was a plain APK (and,
    # reversed, hid genuine APKs behind container names). Keep the
    # original suffix; a suffix-less payload gets a content-derived
    # one. Content-based dispatch downstream makes the name advisory.
    suffix = path.suffix.lower() or _content_suffix(path)
    profile = delivery_profile(provider, arch)
    asset_name = f"{_asset_prefix(package, version)}{digest}--dp_{profile}{suffix}"
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    target = CACHE_DIR / asset_name
    if not target.exists():
        temporary = target.with_name(f".{target.name}.part")
        shutil.copy2(path, temporary)
        temporary.replace(target)
    logging.info("📥 Staged integrity-checked APK cache candidate: %s %s (%s, profile=%s)", package, version, provider, profile)
    return target
