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
_REJECTIONS_FILE = "cache-rejections.json"
def _miss_key(package, version, arch=None, repository=None):
    return (package, version, arch or "", repository or CACHE_TAG)
def _rejections_path(): return CACHE_DIR / _REJECTIONS_FILE
def load_rejections() -> dict:
    try:
        import json as _j; d=_j.loads(_rejections_path().read_text(encoding="utf-8")); return d if isinstance(d, dict) else {}
    except Exception: return {}
def record_rejection(asset_name: str, reason: str, package: str = "", version: str = "") -> None:
    """HQ-H-16: persist rejection (name+reason) so it is not re-downloaded every build."""
    try:
        import json as _j, time as _t
        CACHE_DIR.mkdir(parents=True, exist_ok=True)
        data = load_rejections(); data[asset_name] = {"reason": str(reason), "package": package, "version": version, "recorded_at": _t.time()}
        tmp = _rejections_path().with_name(".cache-rejections.json.part"); tmp.write_text(_j.dumps(data, indent=2)+"\n", encoding="utf-8"); tmp.replace(_rejections_path())
    except OSError: pass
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


def _download_with_gh(repository: str, tag: str, prefix: str) -> list[Path]:
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    pattern = f"{prefix}*"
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


def _candidate_sort_key(path: Path):
    # HQ-M-22: provider-aware winner first, name only as tiebreak.
    from src.cache_policy import provider_rank
    return (provider_rank(_asset_profile(path.name)), path.name)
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
    path: Path, *, arch: str | None = None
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
    except OSError: return False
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
    return validate_asset(path)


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
            if _usable_candidate(candidate, arch=arch):
                restored = _copy_for_build(candidate, app_name, version)
                logging.info("📦 APK cache hit (local): %s %s profile=%s", package, version, _asset_profile(candidate.name))
                return restored

    key = _miss_key(package, version, arch, os.getenv("BASE_APK_CACHE_REPOSITORY") or os.getenv("GITHUB_REPOSITORY"))
    if key in _REMOTE_MISSES:
        return None
    token = os.getenv("GITHUB_TOKEN")
    repository = os.getenv("BASE_APK_CACHE_REPOSITORY") or os.getenv("GITHUB_REPOSITORY")
    if not token or not repository:
        _REMOTE_MISSES.add(key)
        return None

    try:
        release = find_release(Github(auth=Auth.Token(token)).get_repo(repository))
        if release is None:
            _REMOTE_MISSES.add(key)
            return None
        downloaded = _download_with_gh(repository, release.tag_name, prefix)
        for candidate in sorted(downloaded, key=_candidate_sort_key):
            if _usable_candidate(candidate, arch=arch):
                restored = _copy_for_build(candidate, app_name, version)
                logging.info("📦 APK cache hit (GitHub CLI): %s %s profile=%s", package, version, _asset_profile(candidate.name))
                return restored
        matches = [asset for asset in release.get_assets() if asset.name.startswith(prefix)]
        for asset in matches:
            if not _asset_profile(asset.name):
                continue
            try:
                from src.downloader import download_resource
                candidate = download_resource(
                    asset.url,
                    name=asset.name,
                    headers={
                        "Accept": "application/octet-stream",
                        "Authorization": f"Bearer {token}",
                        "X-GitHub-Api-Version": "2022-11-28",
                    },
                )
                if not _usable_candidate(
                    candidate, arch=arch
                ):
                    candidate.unlink(missing_ok=True)
                    continue
                restored = _copy_for_build(candidate, app_name, version)
                candidate.unlink(missing_ok=True)
                logging.info("📦 APK cache hit (GitHub): %s %s profile=%s", package, version, _asset_profile(asset.name))
                return restored
            except Exception as error:
                logging.warning("APK cache asset download failed: %s", error)
    except GithubException as error:
        logging.warning("APK cache lookup failed; using providers: %s", error)
    except Exception as error:
        logging.warning("APK cache lookup failed unexpectedly; using providers: %s", error)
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
