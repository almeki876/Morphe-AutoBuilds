"""Durable cache in a hidden draft Release for patch bundles (.mpp, .rvp, .jar).

Note (audit m-7): manifest verification proves "the restored bytes
match the manifest asset recorded at upload time". The manifest is
itself an asset in the same release with the same write access, so
this detects accidental corruption and single-asset tampering — it
is integrity checking, not authentication of the bundle's origin.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import mimetypes
import os
import re
import shutil
import subprocess
import tempfile
import time
from collections import defaultdict
from pathlib import Path
from typing import Any

try:
    from github import Auth, Github
    from github.GithubException import GithubException, UnknownObjectException
except ImportError:
    Auth = None
    Github = None
    GithubException = Exception
    UnknownObjectException = Exception

CACHE_TAG = os.getenv("PATCH_BUNDLE_CACHE_TAG", "patch-bundle-cache-v1")
CACHE_RELEASE_NAME = "Automated patch bundle cache"
CACHE_RELEASE_MSG = (
    "Workflow-managed patch bundle cache. This draft release is "
    "intentionally hidden and must not be published manually."
)
MANIFEST_FILENAME = "cache-manifest.json"
# Content-addressed dedup (2026-12-26, dual-read stage): one manifest
# asset in the same draft maps every logical asset name
# (source--tag--file) to the sha256 of its bytes and to the single
# canonical asset that stores those bytes.  Identical bytes under many
# logical keys (measured: the CLI jar x44, ~2.23 GB of duplicates) are
# uploaded once; readers resolve logical -> digest -> canonical asset
# and fall back to the legacy logical asset name when the content
# manifest is absent, corrupt, or disagrees with the per-source
# manifest.  Legacy copies are NOT deleted in this stage: deletion
# waits until a real run proves restore via this manifest.
CONTENT_MANIFEST_FILENAME = "content-manifest-v1.json"

# Values that name a moving target rather than a release.  A cached
# bundle recorded under one of these is not a pin: it must never be
# selected as a source's current tag (mirrors
# scripts/resolve_build_tools.py MOVING_SELECTORS).
MOVING_SELECTORS = {"latest", "main", "master", "head", "develop", "trunk"}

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

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")


def is_patch_bundle_file(name: str) -> bool:
    """Check if a filename is a patch bundle or patch metadata file."""
    norm = name.casefold()
    return (
        norm.endswith((".mpp", ".rvp", ".reseam"))
        or (norm.endswith(".jar") and "patch" in norm)
        or norm in ("patches-list.json", "patches.json")
        or norm.startswith("reseam-")
    )


def is_cacheable_tool_file(name: str) -> bool:
    """Check if a filename in tools/<source>/ should be preserved in cache."""
    norm = name.casefold()
    if is_patch_bundle_file(name):
        return True
    # Also preserve CLI jar so complete offline toolchain is intact
    if norm.endswith(".jar") and not ("sources" in norm or "javadoc" in norm):
        return True
    return False


def _encode_component(value: str) -> str:
    return base64.urlsafe_b64encode(value.encode("utf-8")).decode("ascii").rstrip("=")


def _decode_component(value: str) -> str:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4)).decode("utf-8")


def parse_asset_name(asset_name: str) -> tuple[str, str, str] | None:
    """Parse a cache asset name back to (source, tag, original filename).

    New names carry base64url-encoded tag/filename components
    (``<source>--b64_<tag>--b64_<filename>``); legacy raw names
    (``<source>--<tag>--<filename>``) remain readable.
    """
    parts = asset_name.split("--", 2)
    if len(parts) != 3 or not all(parts):
        return None
    source, tag, filename = parts
    if tag.startswith("b64_") and filename.startswith("b64_"):
        try:
            return source, _decode_component(tag[4:]), _decode_component(filename[4:])
        except (ValueError, UnicodeDecodeError):
            return None
    return source, tag, filename


def make_asset_name(source: str, tag: str, filename: str) -> str:
    """Construct a cache asset name.

    RC-A A3-F2: raw concatenation let GitHub's upload sanitization rewrite
    tags/filenames containing ``+`` or non-ASCII characters, corrupting the
    name on round-trip — the completeness gate then failed every run and
    the cache silently went stale for that source. Encode-then-concatenate
    (the base-APK cache's verified pattern) makes the name survive the
    round-trip byte-identically.
    """
    return f"{source}--b64_{_encode_component(tag)}--b64_{_encode_component(filename)}"


_DECORATION_TOKENS = (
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
    """Tokenise a tag suffix on separator boundaries (audit m-1).

    Mirrors ``scripts/save_successful_state.py``: separators fold to
    single boundaries, decoration tokens (ABI spellings, "release")
    are removed as whole tokens only, so their digits never decide
    the ordering and substrings of ordinary words are untouched.
    """
    folded = re.sub(r"[-.+]", "_", segment.casefold())
    for token in _DECORATION_TOKENS:
        folded = re.sub(rf"(?<![a-z0-9]){token}(?![a-z0-9])", " ", folded)
    return [part for part in re.split(r"[_\s]+", folded) if part]


def tag_order_key(tag: str) -> tuple:
    """Deterministic ordering for cached bundle tags (W1-10/C3-02/C2-14).

    The newest release wins: numeric components compare numerically, a
    prerelease sorts *below* the release with the same core version, and
    moving selectors (``latest`` …) sort below every real tag so they can
    never be picked as a source's current tag.  Mirrors the version
    ordering in ``scripts/save_successful_state.py`` (same core
    extraction with digit-run fallback, token-boundary prerelease and
    decoration handling, ``+`` build metadata ignored for digits, and
    zero-padded cores so ``1.2`` and ``1.2.0`` compare equal) — audit
    m-1: the previous copy lacked the decoration stripping, so a
    decorated tag (``1.21.0-release-arm64-v8a``) outranked the plain
    release tag.
    """
    text = str(tag).strip()
    if text.casefold() in MOVING_SELECTORS:
        return (0, (), 0, (), 0, text)
    core_match = re.match(r"[vV]?(\d+(?:\.\d+)*)", text)
    if core_match:
        core = tuple(int(part) for part in core_match.group(1).split("."))
        rest = text[core_match.end():]
    else:
        core = tuple(int(part) for part in re.findall(r"\d+", text))
        rest = ""
    core = core + (0,) * max(0, 8 - len(core))
    all_tokens = _clean_suffix_tokens(rest)
    main_tokens = _clean_suffix_tokens(rest.split("+", 1)[0])
    is_prerelease = any(
        _PRERELEASE_TOKEN_RE.fullmatch(token) for token in all_tokens
    )
    suffix_numbers = tuple(
        int(digits)
        for token in main_tokens
        for digits in re.findall(r"\d+", token)
    )
    return (1, core, 0 if is_prerelease else 1, suffix_numbers, -len(text), text)


def _ordered_cached_tags(tags: Any) -> list[str]:
    """All selectable cached tags, newest first (deterministic).

    Moving selectors are excluded: a moving selector is not a pin and
    must never be recorded as a source's resolved tag (W1-10).  Tags
    are stripped before the moving-selector test (audit m-2): a padded
    ``" latest "`` must not leak through as a selectable tag.
    """
    real = []
    seen: set[str] = set()
    for tag in tags:
        stripped = str(tag).strip()
        if stripped and stripped.casefold() not in MOVING_SELECTORS and stripped not in seen:
            seen.add(stripped)
            real.append(stripped)
    return sorted(real, key=tag_order_key, reverse=True)


def select_cached_tag(tags: Any) -> str | None:
    """Pick the deterministic current tag from a set of cached tags.

    Returns None for an empty set or when only moving selectors are
    present (W1-10).
    """
    ordered = _ordered_cached_tags(tags)
    return ordered[0] if ordered else None


def verify_tool_file_bytes(path: Path) -> bool:
    """Structural integrity of one cacheable tool file (2026-12-11).

    A sha256 manifest only proves the bytes match what was recorded
    at upload; if corrupt bytes were uploaded (e.g. restored from a
    damaged Actions cache and re-uploaded), the manifest certifies
    the corruption.  Bundles/CLI jars are zips: every entry's CRC
    must check out.  patches-list.json must parse as JSON.  Anything
    else cacheable must at least be non-empty.
    """
    import zipfile

    try:
        if not path.is_file() or path.stat().st_size <= 0:
            return False
        name = path.name.casefold()
        if name in ("patches-list.json", "patches.json"):
            json.loads(path.read_text(encoding="utf-8"))
            return True
        if name.endswith((".mpp", ".rvp", ".reseam", ".jar")):
            if not zipfile.is_zipfile(path):
                return False
            with zipfile.ZipFile(path) as archive:
                return archive.testzip() is None
        return True
    except (OSError, ValueError, zipfile.BadZipFile):
        return False


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _is_safe_cache_filename(name: Any) -> bool:
    """Whether a cache filename is a plain flat file name (audit M1).

    Cacheable tool files are flat by construction (the producer only
    ever applies the manifest to ``iterdir()`` names), so anything
    absolute, containing a path separator, or equal to ``.``/``..``
    is not a filename but a traversal attempt.  Manifest entries and
    cache asset names are untrusted until verified -- the names
    carrying the bytes must be treated as untrusted too.
    """
    return (
        isinstance(name, str)
        and bool(name)
        and name not in (".", "..")
        and "/" not in name
        and "\\" not in name
        and "\x00" not in name
        and not Path(name).is_absolute()
    )


def _parse_manifest(raw: bytes, source_name: str, tag: str) -> dict[str, tuple[str, int]] | None:
    """Validate a cache-manifest.json payload for (source, tag).

    Returns ``{filename: (sha256, size)}`` or None when the manifest is
    missing, corrupt, or describes a different source/tag (W1-09).
    """
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict):
        return None
    if data.get("source") != source_name or data.get("tag") != tag:
        return None
    # HQ-M-18: first-run-trust backfill is self-certified; treat as unverified.
    if data.get("first_run_trust") or data.get("unverified"):
        logging.error("Cached manifest for %s@%s is unverified (first-run trust); refusing", source_name, tag); return None
    files = data.get("files")
    if not isinstance(files, list) or not files:
        return None
    # HQ-H-15: manifest-set must match its declared required-set, if present.
    _req = data.get("required_files")
    if _req is not None:
        _names = [e.get("file") for e in files if isinstance(e, dict)] if isinstance(files, list) else []
        if not isinstance(_req, list) or set(_req) != set(_names):
            logging.error("Cached manifest for %s@%s diverges from required bundle set", source_name, tag); return None
    expected: dict[str, tuple[str, int]] = {}
    for entry in files:
        if not isinstance(entry, dict):
            return None
        name = entry.get("file")
        sha256 = entry.get("sha256")
        size = entry.get("size")
        if (
            not _is_safe_cache_filename(name)
            or not isinstance(sha256, str)
            or len(sha256) != 64
            or any(char not in "0123456789abcdef" for char in sha256.casefold())
            # bool is an int subclass: ``size: true`` must not pass as 1.
            or isinstance(size, bool)
            or not isinstance(size, int)
            or size < 0
            # Audit m-3: duplicate entries must not silently collapse;
            # the manifest's file count is part of its claim.
            or name in expected
        ):
            return None
        expected[name] = (sha256.casefold(), size)
    return expected


def _is_sha256_hex(value: Any) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(char in "0123456789abcdef" for char in value.casefold())
    )


def parse_content_manifest(raw: bytes) -> dict[str, dict[str, Any]] | None:
    """Validate a content-manifest payload.

    Returns ``{logical_asset_name: {"sha256", "size", "asset"}}`` or
    None when missing/corrupt/invalid.  Any single invalid entry
    invalidates the whole manifest: readers then use the legacy
    logical names (dual-read fallback) instead of trusting a
    partially-good index, and never install bytes the per-source
    sha256 manifest does not also assert.
    """
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict) or data.get("version") != 1:
        return None
    entries = data.get("entries")
    if not isinstance(entries, dict) or not entries:
        return None
    parsed: dict[str, dict[str, Any]] = {}
    for logical, entry in entries.items():
        if not isinstance(logical, str) or not isinstance(entry, dict):
            return None
        logical_parsed = parse_asset_name(logical)
        if not logical_parsed or logical_parsed[2] == MANIFEST_FILENAME:
            return None
        sha256 = entry.get("sha256")
        size = entry.get("size")
        asset = entry.get("asset")
        if (
            not _is_sha256_hex(sha256)
            or isinstance(size, bool)
            or not isinstance(size, int)
            or size < 0
            or not _is_safe_cache_filename(asset)
            or asset == CONTENT_MANIFEST_FILENAME
        ):
            return None
        parsed[logical] = {
            "sha256": sha256.casefold(),
            "size": size,
            "asset": asset,
        }
    return parsed


def build_content_manifest(
    records: list[dict[str, Any]],
) -> dict[str, Any]:
    """Build the content manifest from logical-key records.

    Each record is ``{"logical", "sha256", "size", "candidates"}``
    where ``candidates`` are the asset names actually storing those
    bytes, best first (the writer prefers a copy at its source's
    current tag).  The first candidate becomes the canonical asset;
    records without a candidate or a valid digest are dropped rather
    than pointing at bytes that may not exist.  ``digests`` carries
    the refcount prune protection is computed from.
    """
    entries: dict[str, dict[str, Any]] = {}
    for record in records:
        logical = record.get("logical")
        sha256 = record.get("sha256")
        size = record.get("size")
        candidates = [
            name
            for name in record.get("candidates") or []
            if _is_safe_cache_filename(name)
            and name != CONTENT_MANIFEST_FILENAME
        ]
        if (
            not isinstance(logical, str)
            or not parse_asset_name(logical)
            or parse_asset_name(logical)[2] == MANIFEST_FILENAME
            or not _is_sha256_hex(sha256)
            or isinstance(size, bool)
            or not isinstance(size, int)
            or size < 0
            or not candidates
        ):
            continue
        entries[logical] = {
            "sha256": sha256.casefold(),
            "size": size,
            "asset": candidates[0],
        }
    digests: dict[str, dict[str, Any]] = {}
    for entry in entries.values():
        slot = digests.setdefault(
            entry["sha256"],
            {"asset": entry["asset"], "size": entry["size"], "refcount": 0},
        )
        slot["refcount"] += 1
    return {"version": 1, "entries": entries, "digests": digests}


def content_manifest_stats(entries: dict[str, dict[str, Any]]) -> dict[str, int]:
    """Entry/digest/duplicate accounting for logs and prune plans."""
    by_digest: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for entry in entries.values():
        by_digest[entry["sha256"]].append(entry)
    return {
        "entries": len(entries),
        "digests": len(by_digest),
        "duplicate_entries": len(entries) - len(by_digest),
        "duplicate_bytes": sum(
            entry["size"]
            for group in by_digest.values()
            for entry in group[1:]
        ),
    }


def _verify_and_install(
    staged: dict[str, Path],
    source_name: str,
    tag: str,
    dest_dir: Path,
) -> list[str]:
    """Verify a staged single-tag bundle against its manifest and install it.

    ``staged`` maps original filename -> downloaded file for exactly one
    tag.  Fail-closed (W1-09): without a valid manifest, with any file
    missing/extra, or with any size/sha256 mismatch, nothing is
    installed and an empty list is returned — unverified bytes must
    never reach ``tools/<source>/``.
    """
    manifest_path = staged.get(MANIFEST_FILENAME)
    if manifest_path is None:
        logging.error(
            "  ❌ Cached bundle for %s@%s has no %s; refusing to restore "
            "unverified bytes",
            source_name,
            tag,
            MANIFEST_FILENAME,
        )
        return []
    try:
        raw = manifest_path.read_bytes()
    except OSError as e:
        logging.error("  ❌ Could not read cached manifest for %s@%s: %s", source_name, tag, e)
        return []
    expected = _parse_manifest(raw, source_name, tag)
    if expected is None:
        logging.error(
            "  ❌ Cached manifest for %s@%s is missing/corrupt or describes "
            "a different bundle; refusing to restore",
            source_name,
            tag,
        )
        return []

    candidates = {name: path for name, path in staged.items() if name != MANIFEST_FILENAME}
    if set(candidates) != set(expected):
        logging.error(
            "  ❌ Cached bundle for %s@%s is incomplete or has extra files "
            "(manifest: %s; downloaded: %s); refusing to restore",
            source_name,
            tag,
            sorted(expected),
            sorted(candidates),
        )
        return []

    for name, path in sorted(candidates.items()):
        want_sha256, want_size = expected[name]
        try:
            actual_size = path.stat().st_size
            actual_sha256 = _sha256_file(path)
        except OSError as e:
            logging.error("  ❌ Could not inspect restored %s: %s", name, e)
            return []
        if not verify_tool_file_bytes(path):
            # Manifest matches but the bytes themselves are corrupt
            # (corruption was uploaded and then certified): refuse.
            logging.error(
                "  ❌ Cached file %s for %s@%s is structurally corrupt; "
                "refusing to restore the bundle",
                name,
                source_name,
                tag,
            )
            return []
        if actual_size != want_size or actual_sha256 != want_sha256:
            logging.error(
                "  ❌ Cached file %s for %s@%s failed sha256/size verification; "
                "refusing to restore the bundle",
                name,
                source_name,
                tag,
            )
            return []

    # Audit m-4: remove stale cacheable files from the destination
    # that are not part of the verified set, so an old bundle file
    # cannot sit next to the freshly verified set and be picked up
    # downstream.  Only cacheable tool files are touched.
    try:
        for existing in dest_dir.iterdir():
            if (
                existing.is_file()
                and existing.name not in candidates
                and existing.name != MANIFEST_FILENAME
                and is_cacheable_tool_file(existing.name)
            ):
                logging.info(
                    "  🧹 Removing stale cached file %s from %s (not in "
                    "verified bundle for %s@%s)",
                    existing.name,
                    dest_dir,
                    source_name,
                    tag,
                )
                existing.unlink()
    except OSError as e:
        logging.warning("  ⚠️ Could not sweep stale files in %s: %s", dest_dir, e)

    restored: list[str] = []
    for name, path in sorted(candidates.items()):
        target = dest_dir / name
        try:
            path.replace(target)
        except OSError as e:
            # HQ-M-30: failed install must not leave a partial tools/ set.
            logging.error("  ❌ Install of %s failed midway (%s); cleaning %d installed file(s)", name, e, len(restored))
            for done in restored:
                (dest_dir / done).unlink(missing_ok=True)
            raise
        restored.append(name)
        logging.info("  ⚡ Restored %s from draft release cache -> %s", name, target)
    return restored


def _get_github(token: str | None = None) -> Any:
    tok = (token or os.environ.get("GITHUB_TOKEN", "")).strip()
    if not tok or Github is None:
        return None
    # PDCA P-15: page listings at 100, not PyGithub's default 30.
    return Github(auth=Auth.Token(tok), per_page=100) if Auth else Github(tok, per_page=100)


def find_cache_release(repo: Any, create: bool = False) -> Any:
    """Find or optionally create the hidden draft cache release."""
    try:
        for release in repo.get_releases():
            if release.tag_name == CACHE_TAG:
                return release
    except (GithubException, UnknownObjectException) as e:
        logging.warning("Could not list releases: %s", e)
        return None

    if create:
        try:
            release = repo.create_git_release(
                tag=CACHE_TAG,
                name=CACHE_RELEASE_NAME,
                message=CACHE_RELEASE_MSG,
                draft=True,
                prerelease=False,
            )
            logging.info("Created draft patch bundle cache release %s", CACHE_TAG)
            return release
        except GithubException as e:
            logging.error("Failed to create draft cache release %s: %s", CACHE_TAG, e)
            return None
    return None


def get_cached_bundle_tags(repository: str | None = None, token: str | None = None) -> dict[str, str]:
    """Return `{source_name: tag}` for all sources present in the draft cache release.

    The tag per source is chosen deterministically with
    :func:`select_cached_tag` (newest release; moving selectors are
    never reported) instead of whichever asset the listing happened to
    return last (W1-10/C3-02/C2-14).  Callers that must tell "cache
    is empty" apart from "cache could not be listed" (a draft release
    is invisible to a contents:read token) use
    :func:`get_cached_bundle_tags_with_status`.
    """
    tags, _known = get_cached_bundle_tags_with_status(repository, token)
    return tags


def get_cached_bundle_tags_with_status(
    repository: str | None = None, token: str | None = None
) -> tuple[dict[str, str], bool]:
    """Return ``({source_name: tag}, listing_known)`` for the draft cache.

    ``listing_known`` is True only when a listing actually succeeded
    (gh exit 0, or the draft release was found via PyGithub).  When
    every route fails -- e.g. the job token is contents:read, which
    cannot see draft releases at all -- it is False and the empty
    dict must not be read as "no cached bundle exists"
    (2026-12-23: the 23:00 check job reported exactly that for
    gindoki19 while the bundle was cached and the build job, with
    contents:write, restored it fine).
    """
    repo_slug = (repository or os.environ.get("GITHUB_REPOSITORY", "")).strip()
    tok = (token or os.environ.get("GITHUB_TOKEN", "")).strip()

    def _collapse(asset_names: Any) -> dict[str, str]:
        tags_by_source: dict[str, set[str]] = defaultdict(set)
        for asset_name in asset_names:
            parsed = parse_asset_name(str(asset_name).strip())
            if parsed:
                source, tag, filename = parsed
                # Audit M2: the manifest asset alone is not evidence
                # that a bundle exists at a tag.  A manifest-only tag
                # (producible by the producer backfill) must not be
                # selected/reported while a complete older bundle
                # exists; it still serves verification once its tag is
                # selected via a real bundle asset.
                if filename == MANIFEST_FILENAME:
                    continue
                tags_by_source[source].add(tag)
        collapsed: dict[str, str] = {}
        for source, tags in tags_by_source.items():
            selected = select_cached_tag(tags)
            if selected is not None:
                collapsed[source] = selected
        return collapsed

    # Try gh CLI first if available (fast and runner-native)
    if repo_slug:
        try:
            env = dict(os.environ)
            if tok:
                env["GH_TOKEN"] = tok
            cmd = [
                "gh", "release", "view", CACHE_TAG,
                "--repo", repo_slug,
                "--json", "assets",
                "--jq", ".assets.[].name",
            ]
            result = subprocess.run(cmd, env=env, capture_output=True, text=True, check=False)
            if result.returncode == 0:
                return _collapse(result.stdout.splitlines()), True
        except Exception as e:
            logging.warning("gh release view failed: %s", e)

    # PyGithub fallback
    gh = _get_github(tok)
    if gh and repo_slug:
        try:
            repo = gh.get_repo(repo_slug)
            rel = find_cache_release(repo, create=False)
            if rel:
                return _collapse(asset.name for asset in rel.get_assets()), True
        except Exception as e:
            logging.warning("PyGithub get_cached_bundle_tags failed: %s", e)

    return {}, False


def _gh_download_patterns(
    repo_slug: str, env: dict, patterns: list[str], dest_dir: Path
) -> bool:
    cmd = ["gh", "release", "download", CACHE_TAG, "--repo", repo_slug]
    for pattern in patterns:
        cmd.extend(["--pattern", pattern])
    cmd.extend(["--dir", str(dest_dir), "--clobber"])
    result = subprocess.run(
        cmd, env=env, capture_output=True, text=True, check=False
    )
    return result.returncode == 0


def _apply_content_manifest_gh(
    staged_by_tag: dict[str, dict[str, Path]],
    staging_dir: Path,
    source_name: str,
    repo_slug: str,
    env: dict,
) -> None:
    """Dual-read resolution over the gh-staged legacy download.

    Downloads the content manifest (one small asset) and, for every
    staged tag whose per-source manifest agrees with a content entry,
    the canonical asset storing those bytes (one batched download).
    A missing/corrupt content manifest, a digest disagreement, or a
    missing/mismatched canonical asset leaves the legacy staged file
    in place for that filename -- fail-safe to the pre-dedup path,
    never a wrong bundle (the per-source sha256 verification in
    _verify_and_install is unchanged) and never a retry storm (at
    most two extra gh calls per restore).
    """
    manifest_dir = staging_dir / ".content-manifest"
    manifest_dir.mkdir(parents=True, exist_ok=True)
    if not _gh_download_patterns(
        repo_slug, env, [CONTENT_MANIFEST_FILENAME], manifest_dir
    ):
        logging.info(
            "  ℹ️ No content manifest in patch bundle cache; "
            "restoring %s via legacy asset names",
            source_name,
        )
        return
    manifest_path = manifest_dir / CONTENT_MANIFEST_FILENAME
    try:
        entries = parse_content_manifest(manifest_path.read_bytes())
    except OSError:
        entries = None
    if entries is None:
        logging.warning(
            "  ⚠️ Content manifest is corrupt/invalid; restoring %s "
            "via legacy asset names",
            source_name,
        )
        return

    plans: dict[str, dict[str, dict[str, Any]]] = {}
    needed: set[str] = set()
    for tag, files in staged_by_tag.items():
        manifest_file = files.get(MANIFEST_FILENAME)
        if manifest_file is None:
            continue
        try:
            expected = _parse_manifest(
                manifest_file.read_bytes(), source_name, tag
            )
        except OSError:
            expected = None
        if expected is None:
            continue
        for filename, (want_sha, want_size) in expected.items():
            logical = make_asset_name(source_name, tag, filename)
            entry = entries.get(logical)
            if entry is None or entry["asset"] == logical:
                continue
            if entry["sha256"] != want_sha or entry["size"] != want_size:
                logging.warning(
                    "  ⚠️ Content manifest entry for %s disagrees with "
                    "the bundle manifest (digest/size); using the "
                    "legacy asset for %s",
                    logical,
                    filename,
                )
                continue
            plans.setdefault(tag, {})[filename] = entry
            if not (staging_dir / entry["asset"]).is_file():
                needed.add(entry["asset"])
    if needed and not _gh_download_patterns(
        repo_slug, env, sorted(needed), staging_dir
    ):
        logging.warning(
            "  ⚠️ Could not download canonical content asset(s) %s; "
            "using legacy assets where present",
            sorted(needed),
        )
    for tag, file_plans in plans.items():
        for filename, entry in file_plans.items():
            canonical_path = staging_dir / entry["asset"]
            try:
                verified = (
                    canonical_path.is_file()
                    and canonical_path.stat().st_size == entry["size"]
                    and _sha256_file(canonical_path) == entry["sha256"]
                )
            except OSError:
                verified = False
            if not verified:
                logging.warning(
                    "  ⚠️ Canonical asset %s for %s@%s/%s is missing or "
                    "fails sha256; using the legacy asset where present",
                    entry["asset"],
                    source_name,
                    tag,
                    filename,
                )
                continue
            resolved_dir = staging_dir / ".resolved" / tag
            resolved_dir.mkdir(parents=True, exist_ok=True)
            resolved_path = resolved_dir / filename
            shutil.copyfile(canonical_path, resolved_path)
            staged_by_tag[tag][filename] = resolved_path
            logging.info(
                "  ⚡ Content-manifest resolution: %s -> %s "
                "(sha256 %s) for %s@%s/%s",
                make_asset_name(source_name, tag, filename),
                entry["asset"],
                entry["sha256"],
                source_name,
                tag,
                filename,
            )


def _download_asset_curl(asset: Any, dest_path: Path, tok: str) -> bool:
    """Download one release asset to dest_path via .part + rename."""
    part_path = dest_path.with_name(dest_path.name + ".part")
    headers = ["-H", "Accept: application/octet-stream"]
    config = ""
    if tok:
        # AC-06: credentials via stdin config, never argv.
        headers.extend(["--config", "-"])
        config = f'header = "Authorization: token {tok}"\n'
    cmd = [
        "curl", "-fsSL", "--retry", "3", *headers,
        asset.url, "-o", str(part_path),
    ]
    if subprocess.run(
        cmd, capture_output=True, check=False, input=config.encode()
    ).returncode != 0:
        part_path.unlink(missing_ok=True)
        return False
    part_path.replace(dest_path)
    return True


def restore_cached_bundle_with_tag(
    source_name: str,
    dest_dir: Path,
    repository: str | None = None,
    token: str | None = None,
) -> list[str]:
    """Restore the cached tool/patch files for source_name from the draft release.

    Candidate tags are tried newest-first, and a tag is installed only
    after every file verifies against the sha256 manifest recorded at
    upload time (W1-09/C3-01): a mixed-tag download, a missing/corrupt
    manifest, or a single mismatched byte rejects that tag — never the
    bytes, which are not installed — and the restore falls back to the
    next older tag instead of failing outright (audit A-M8-R).  Only
    when no cached tag verifies does the restore return empty.
    """
    repo_slug = (repository or os.environ.get("GITHUB_REPOSITORY", "")).strip()
    tok = (token or os.environ.get("GITHUB_TOKEN", "")).strip()

    dest_dir.mkdir(parents=True, exist_ok=True)

    # Try gh release download first
    if repo_slug:
        try:
            env = dict(os.environ)
            if tok:
                env["GH_TOKEN"] = tok
            with tempfile.TemporaryDirectory(
                prefix=".restore-", dir=dest_dir
            ) as staging:
                staging_dir = Path(staging)
                cmd = [
                    "gh", "release", "download", CACHE_TAG,
                    "--repo", repo_slug,
                    "--pattern", f"{source_name}--*",
                    "--dir", str(staging_dir),
                    "--clobber",
                ]
                result = subprocess.run(cmd, env=env, capture_output=True, text=True, check=False)
                if result.returncode == 0:
                    staged_by_tag: dict[str, dict[str, Path]] = defaultdict(dict)
                    for downloaded in sorted(staging_dir.glob(f"{source_name}--*")):
                        parsed = parse_asset_name(downloaded.name)
                        if not parsed or parsed[0] != source_name:
                            continue
                        _, tag, orig_filename = parsed
                        if not _is_safe_cache_filename(orig_filename):
                            logging.error(
                                "  ❌ Cached asset for %s has an unsafe "
                                "filename %r; refusing to restore",
                                source_name,
                                orig_filename,
                            )
                            continue
                        staged_by_tag[tag][orig_filename] = downloaded
                    _apply_content_manifest_gh(
                        staged_by_tag, staging_dir, source_name, repo_slug, env
                    )
                    candidates = _ordered_cached_tags(
                        tag
                        for tag, files in staged_by_tag.items()
                        if any(fn != MANIFEST_FILENAME for fn in files)
                    )
                    # Audit A-M8-R: a bundle that fails verification
                    # (corrupt bytes, bad manifest) must not hard-fail
                    # the restore while an older cached tag verifies —
                    # walk the tags newest-first and install the first
                    # one that passes.
                    for selected in candidates:
                        installed = _verify_and_install(
                            staged_by_tag[selected], source_name, selected, dest_dir
                        )
                        if installed:
                            return installed, selected
                        logging.warning(
                            "  ⚠️ Cached bundle for %s@%s failed verification; "
                            "trying the next cached tag",
                            source_name,
                            selected,
                        )
                    if candidates:
                        return [], None
                    if staged_by_tag:
                        logging.error(
                            "  ❌ Cached bundle for %s exists only under moving "
                            "selector tag(s) %s; refusing to restore",
                            source_name,
                            sorted(staged_by_tag),
                        )
                        return [], None
        except Exception as e:
            logging.warning("gh release download fallback error: %s", e)

    # PyGithub fallback: download into a staging dir with .part+rename so
    # an interrupted transfer can never leave truncated bytes at the
    # trusted filename (C3-01), then run the same manifest verification.
    gh = _get_github(tok)
    if gh and repo_slug:
        try:
            repo = gh.get_repo(repo_slug)
            rel = find_cache_release(repo, create=False)
            if rel:
                assets_by_tag: dict[str, list[tuple[Any, str]]] = defaultdict(list)
                assets_by_name: dict[str, Any] = {}
                for asset in rel.get_assets():
                    # A starter asset is an interrupted upload: its
                    # bytes are incomplete by definition and must
                    # never be downloaded as a bundle member.
                    if isinstance(getattr(asset, "state", None), str) and asset.state != "uploaded":
                        logging.warning(
                            "  ⚠️ Skipping incomplete (starter) cached "
                            "asset %s",
                            asset.name,
                        )
                        continue
                    assets_by_name[asset.name] = asset
                    parsed = parse_asset_name(asset.name)
                    if not parsed or parsed[0] != source_name:
                        continue
                    _, tag, orig_filename = parsed
                    assets_by_tag[tag].append((asset, orig_filename))
                # Dual-read: load the content manifest when present.
                # Absent/corrupt means legacy logical names only.
                content_entries: dict[str, dict[str, Any]] | None = None
                content_asset = assets_by_name.get(CONTENT_MANIFEST_FILENAME)
                if content_asset is not None:
                    with tempfile.TemporaryDirectory(
                        prefix=".content-manifest-", dir=dest_dir
                    ) as manifest_staging:
                        manifest_path = (
                            Path(manifest_staging) / CONTENT_MANIFEST_FILENAME
                        )
                        if _download_asset_curl(content_asset, manifest_path, tok):
                            try:
                                content_entries = parse_content_manifest(
                                    manifest_path.read_bytes()
                                )
                            except OSError:
                                content_entries = None
                    if content_entries is None:
                        logging.warning(
                            "  ⚠️ Content manifest is corrupt/invalid; "
                            "restoring %s via legacy asset names",
                            source_name,
                        )
                # Audit M1: validate every selected-tag filename
                # BEFORE any download writes to disk.  The old code
                # built the curl output path from the raw asset name
                # first, so a traversal/absolute name wrote attacker
                # bytes to an arbitrary path before verification could
                # refuse.  An unsafe name anywhere in the cache fails
                # the restore closed.
                if any(
                    not _is_safe_cache_filename(orig_filename)
                    for entries in assets_by_tag.values()
                    for _, orig_filename in entries
                ):
                    logging.error(
                        "  ❌ Cached bundle for %s contains an unsafe "
                        "filename; refusing to restore",
                        source_name,
                    )
                    return [], None
                def _tag_has_bundle(tag: str, entries: list) -> bool:
                    if any(fn != MANIFEST_FILENAME for _, fn in entries):
                        return True
                    # Deduped bundle: only the per-source manifest
                    # remains under this source's names, the bytes
                    # resolve through the content manifest.
                    if content_entries and any(
                        fn == MANIFEST_FILENAME for _, fn in entries
                    ):
                        return any(
                            (parsed := parse_asset_name(logical))
                            and parsed[0] == source_name
                            and parsed[1] == tag
                            for logical in content_entries
                        )
                    return False

                candidates = _ordered_cached_tags(
                    tag
                    for tag, entries in assets_by_tag.items()
                    if _tag_has_bundle(tag, entries)
                )
                if not candidates:
                    if assets_by_tag:
                        logging.error(
                            "  ❌ Cached bundle for %s exists only under moving "
                            "selector tag(s) %s; refusing to restore",
                            source_name,
                            sorted(assets_by_tag),
                        )
                    return [], None
                # Audit A-M8-R: same newest-first fallback as the gh
                # path — a tag whose download or verification fails
                # does not end the restore while an older tag remains.
                for selected in candidates:
                    with tempfile.TemporaryDirectory(
                        prefix=".restore-", dir=dest_dir
                    ) as staging:
                        staging_dir = Path(staging)
                        staged: dict[str, Path] = {}
                        legacy_by_file = {
                            fn: asset
                            for asset, fn in assets_by_tag[selected]
                        }
                        # Manifest first: it decides which files the
                        # bundle must contain, so content-manifest
                        # resolution can supply files whose legacy
                        # asset was deduped away.
                        manifest_asset = legacy_by_file.get(MANIFEST_FILENAME)
                        expected = None
                        if manifest_asset is not None:
                            manifest_path = staging_dir / MANIFEST_FILENAME
                            if _download_asset_curl(
                                manifest_asset, manifest_path, tok
                            ):
                                staged[MANIFEST_FILENAME] = manifest_path
                                try:
                                    expected = _parse_manifest(
                                        manifest_path.read_bytes(),
                                        source_name,
                                        selected,
                                    )
                                except OSError:
                                    expected = None
                        download_failed = False
                        if expected is not None:
                            extra_legacy = (
                                set(legacy_by_file)
                                - {MANIFEST_FILENAME}
                                - set(expected)
                            )
                            if extra_legacy:
                                # Preserve the fail-closed set check:
                                # legacy assets the manifest does not
                                # list reject this tag, exactly as the
                                # gh path's staged-set comparison does.
                                logging.error(
                                    "  ❌ Cached bundle for %s@%s has "
                                    "extra legacy files %s; refusing "
                                    "this tag",
                                    source_name,
                                    selected,
                                    sorted(extra_legacy),
                                )
                                continue
                        filenames = (
                            sorted(expected)
                            if expected is not None
                            else sorted(
                                fn
                                for fn in legacy_by_file
                                if fn != MANIFEST_FILENAME
                            )
                        )
                        for orig_filename in filenames:
                            logical = make_asset_name(
                                source_name, selected, orig_filename
                            )
                            entry = (
                                content_entries.get(logical)
                                if content_entries
                                else None
                            )
                            canonical_asset = None
                            if entry is not None and expected is not None:
                                want_sha, want_size = expected[orig_filename]
                                if (
                                    entry["sha256"] == want_sha
                                    and entry["size"] == want_size
                                    and entry["asset"] != logical
                                ):
                                    canonical_asset = assets_by_name.get(
                                        entry["asset"]
                                    )
                                    if canonical_asset is None:
                                        logging.warning(
                                            "  ⚠️ Canonical asset %s for "
                                            "%s is absent; using the "
                                            "legacy asset where present",
                                            entry["asset"],
                                            logical,
                                        )
                                elif entry["asset"] != logical:
                                    logging.warning(
                                        "  ⚠️ Content manifest entry "
                                        "for %s disagrees with the "
                                        "bundle manifest; using the "
                                        "legacy asset",
                                        logical,
                                    )
                            final_path = staging_dir / orig_filename
                            downloaded = False
                            if canonical_asset is not None and (
                                _download_asset_curl(
                                    canonical_asset, final_path, tok
                                )
                            ):
                                try:
                                    downloaded = (
                                        final_path.stat().st_size
                                        == entry["size"]
                                        and _sha256_file(final_path)
                                        == entry["sha256"]
                                    )
                                except OSError:
                                    downloaded = False
                                if downloaded:
                                    logging.info(
                                        "  ⚡ Content-manifest "
                                        "resolution: %s -> %s "
                                        "(sha256 %s) for %s@%s/%s",
                                        logical,
                                        entry["asset"],
                                        entry["sha256"],
                                        source_name,
                                        selected,
                                        orig_filename,
                                    )
                                else:
                                    logging.warning(
                                        "  ⚠️ Canonical asset %s for "
                                        "%s fails sha256; using the "
                                        "legacy asset where present",
                                        entry["asset"],
                                        logical,
                                    )
                                    final_path.unlink(missing_ok=True)
                            if not downloaded:
                                legacy_asset = legacy_by_file.get(
                                    orig_filename
                                )
                                if legacy_asset is None or not (
                                    _download_asset_curl(
                                        legacy_asset, final_path, tok
                                    )
                                ):
                                    logging.error(
                                        "  ❌ Failed to download cached "
                                        "file %s for %s@%s",
                                        orig_filename,
                                        source_name,
                                        selected,
                                    )
                                    download_failed = True
                                    break
                            staged[orig_filename] = final_path
                        if download_failed:
                            continue
                        installed = _verify_and_install(
                            staged, source_name, selected, dest_dir
                        )
                        if installed:
                            return installed, selected
                        logging.warning(
                            "  ⚠️ Cached bundle for %s@%s failed verification; "
                            "trying the next cached tag",
                            source_name,
                            selected,
                        )
                return [], None
        except Exception as e:
            logging.warning("PyGithub restore_cached_bundle failed: %s", e)

    return [], None


def upload_with_retry(release: Any, path: Path, asset_name: str) -> bool:
    """Upload asset to GitHub release with retries."""
    content_type = mimetypes.guess_type(path.name)[0] or "application/octet-stream"
    for attempt in range(1, 4):
        try:
            release.upload_asset(
                str(path),
                label=asset_name,
                content_type=content_type,
                name=asset_name,
            )
            return True
        except GithubException as e:
            # Permanent cap rejection (2026-12-11 job-log archive):
            # a full release stays full until pruned; retrying only
            # burns time.  Transient errors keep their retries.
            detail = str(e).lower()
            if "file_count" in detail or "file count" in detail:
                logging.error("Failed to upload %s (asset cap): %s", asset_name, e)
                return False
            if attempt == 3:
                logging.error("Failed to upload %s after 3 attempts: %s", asset_name, e)
                return False
            time.sleep(5 * attempt)
    return False


def restore_cached_bundle(source_name, dest_dir, repository=None, token=None):
    """Compat wrapper (HQ-H-42): returns files only; new callers use _with_tag."""
    files, _tag = restore_cached_bundle_with_tag(source_name, dest_dir, repository, token)
    return files
