"""Upload latest patch bundles (.mpp, .rvp, .jar) to a hidden draft Release.

This ensures that even if an upstream patch repository is later deleted or
blocked by GitHub TOS, the build workflow retains an authoritative copy of
the latest patch bundle to continue builds uninterrupted.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import subprocess
import sys
import tempfile
from collections import defaultdict
from pathlib import Path
import pathlib
from typing import Any

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
if str(REPOSITORY_ROOT) not in sys.path:
    sys.path.insert(0, str(REPOSITORY_ROOT))

from src import cache_policy
from src.patch_bundle_cache import (
    CACHE_TAG,
    CONTENT_MANIFEST_FILENAME,
    _get_github,
    _is_safe_cache_filename,
    _parse_manifest,
    build_content_manifest,
    content_manifest_stats,
    find_cache_release,
    is_cacheable_tool_file,
    is_patch_bundle_file,
    make_asset_name,
    parse_asset_name,
    parse_content_manifest,
    restore_cached_bundle_with_tag,
    upload_with_retry,
)

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
TOOLS_DIR = Path(os.getenv("TOOLS_DIR", "tools"))
STATE_FILE = Path("last-tags.json")
PATCH_CONFIG_FILE = Path("my-patch-config.json")
TOOL_FAILURES_FILE = Path("build-metadata") / "tool-download-failures.json"
FAILURES_FILE = Path("build-metadata") / "cache-population-failures.json"
MANIFEST_FILENAME = "cache-manifest.json"


def _safe_asset_size(asset) -> int:
    """Asset byte size; 0 when the object does not carry a real one."""
    size = getattr(asset, "size", 0)
    return size if isinstance(size, int) and size >= 0 else 0


def _read_last_tags() -> dict[str, str]:
    if not STATE_FILE.is_file():
        return {}
    try:
        data = json.loads(STATE_FILE.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as e:
        # Fail closed (RC-C V-A13): corruption read as {} makes
        # _effective_tag fall back to the moving selector "latest",
        # caching bundles under a non-pin.
        raise RuntimeError(
            f"last-tags.json is corrupt ({e}); refusing to treat "
            "recorded state as empty."
        ) from e
    if not isinstance(data, dict):
        raise RuntimeError("last-tags.json is not a JSON object")
    return {k: str(v) for k, v in data.items() if isinstance(v, str)}


def configured_sources() -> list[str]:
    """Names of every source configured under ``sources/``.

    This is the population the bundle cache is expected to cover: a
    configured source with no bundle asset in the cache is a source
    whose apps silently lose their fallback on the next run.
    """
    from scripts.check_upstream_sources import iter_sources

    return sorted({str(source["name"]) for source in iter_sources()})


def source_dirs_to_cache(tools_dir: Path, configured: list[str]) -> list[Path]:
    """Configured source directories under ``tools/``, sorted.

    ``tools/`` also holds non-source directories (``bin`` for the
    pinned CLI binaries); iterating those as patch sources logged
    a spurious "No resolvable tag for bin" error every run.
    """
    names = set(configured)
    return [
        entry
        for entry in sorted(tools_dir.iterdir())
        if entry.is_dir() and entry.name in names
    ]


def find_uncovered_sources(
    configured: list[str],
    covered: dict[str, set[str]],
    tags: dict[str, str],
    manifested: dict[str, set[str]] | None = None,
) -> list[dict[str, str]]:
    """Configured sources with no usable bundle asset at their resolved tag.

    ``covered`` maps a source name to the set of tags for which the
    cache holds at least one patch-bundle file.  A source whose tag
    could not be resolved cannot be verified either and is reported
    as uncovered.

    R7-B-03: bundle-file presence alone is NOT coverage.  A tag whose
    bundle files have no ``cache-manifest.json`` is unrestorable —
    restore refuses manifest-less bundles fail-closed — so when
    ``manifested`` (source -> tags holding a manifest asset) is given,
    such a tag is reported uncovered with reason ``"no-manifest"`` and
    named explicitly.  ``manifested=None`` keeps the historical
    bundle-presence-only behaviour for callers that do not track it.
    Each entry carries ``"reason"``: ``"no-bundle"`` (no bundle file
    at the tag) or ``"no-manifest"`` (bundle files, no manifest).
    """
    missing: list[dict[str, str]] = []
    for source in configured:
        tag = tags.get(source, "")
        if not tag or tag not in covered.get(source, set()):
            missing.append({"source": source, "tag": tag, "reason": "no-bundle"})
        elif manifested is not None and tag not in manifested.get(source, set()):
            missing.append({"source": source, "tag": tag, "reason": "no-manifest"})
    return missing


def _split_env_list(value: str) -> list[str]:
    """Split a scope env value: JSON array first, comma-split fallback.

    Workflow inputs arrive in two shapes: ``UPDATED_SOURCES`` /
    ``UPDATED_APPS`` are comma-separated strings, while
    ``APK_UPDATED_APPS`` is a JSON array string (default ``'[]'``,
    AO2-WF-01).  A JSON array parses to its items; ``'[]'`` means "no
    APK scope" (empty list), not an error.  Anything that is not a JSON
    array falls back to the historical comma split, so a bare app name
    or malformed input never crashes the parser.
    """
    text = (value or "").strip()
    if not text:
        return []
    if text.startswith("["):
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError:
            parsed = None
        if isinstance(parsed, list):
            return [str(item).strip() for item in parsed if str(item).strip()]
        if isinstance(parsed, str) and parsed.strip():
            return [parsed.strip()]
    return [item.strip() for item in text.split(",") if item.strip()]


def load_app_sources() -> dict[str, set[str]]:
    """Map every enabled app to the patch sources it uses.

    Read from ``my-patch-config.json`` with the same enablement rule as
    ``scripts/prepare_matrix.py`` (``enabled`` / ``skip_build``), so the
    gate's view of "which apps need which source" matches the build
    matrix's view.
    """
    if not PATCH_CONFIG_FILE.is_file():
        raise RuntimeError(
            "my-patch-config.json not found; cannot determine which patch "
            "sources the requested apps use"
        )
    try:
        data = json.loads(PATCH_CONFIG_FILE.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as e:
        raise RuntimeError(f"my-patch-config.json is unreadable: {e}") from e
    mapping: dict[str, set[str]] = defaultdict(set)
    for entry in data.get("patch_list", []) or []:
        if not isinstance(entry, dict):
            continue
        if entry.get("enabled", True) is False or entry.get("skip_build", False) is True:
            continue
        app = str(entry.get("app_name") or "").strip()
        source = str(entry.get("source") or "").strip()
        if app and source:
            mapping[app].add(source)
    return dict(mapping)


def determine_required_sources(
    configured: list[str],
    environ: dict[str, str],
) -> tuple[list[str], dict[str, list[str]]]:
    """Patch sources this run actually needs, from the workflow inputs.

    Scope (mirrors ``scripts/prepare_matrix.py``'s selection):

    * ``BUILD_ALL_SOURCES=true`` — every configured source.
    * ``UPDATED_SOURCES`` / ``UPDATED_APPS`` / ``APK_UPDATED_APPS`` set —
      the named sources plus the sources of the named apps.
      ``APK_UPDATED_APPS`` arrives as a JSON array string (default
      ``'[]'``, meaning no APK scope); ``_split_env_list`` accepts that
      shape as well as comma lists.
    * none set (scheduled run, or no inputs) — every configured source,
      i.e. the historical behaviour.

    Returns ``(required_sources, apps_by_source)``; the second element
    names, per required source, the requested apps that need it, for the
    fail-closed message.  A scope that resolves to no source at all is
    a configuration error and raises: running the gate against an empty
    scope would pass every run vacuously.
    """
    configured_set = set(configured)
    if (environ.get("BUILD_ALL_SOURCES", "") or "").strip().lower() == "true":
        return sorted(configured_set), {}
    requested_sources = _split_env_list(environ.get("UPDATED_SOURCES", ""))
    requested_apps = list(
        dict.fromkeys(
            _split_env_list(environ.get("UPDATED_APPS", ""))
            + _split_env_list(environ.get("APK_UPDATED_APPS", ""))
        )
    )
    if not requested_sources and not requested_apps:
        return sorted(configured_set), {}

    app_sources = load_app_sources()
    required: set[str] = set()
    apps_by_source: dict[str, set[str]] = defaultdict(set)
    for name in requested_sources:
        if name in configured_set:
            required.add(name)
        else:
            logging.warning("Requested source %s is not configured; ignoring", name)
    unknown_apps: list[str] = []
    for app in requested_apps:
        sources = app_sources.get(app)
        if not sources:
            unknown_apps.append(app)
            continue
        for source in sources:
            if source in configured_set:
                required.add(source)
                apps_by_source[source].add(app)
            else:
                logging.warning(
                    "App %s uses source %s, which is not configured; ignoring",
                    app,
                    source,
                )
    for app in unknown_apps:
        logging.warning(
            "Requested app %s has no enabled patch entry; ignoring", app
        )
    if not required:
        raise RuntimeError(
            "Run scope resolves to no patch source (requested sources: "
            f"{requested_sources or '-'}, requested apps: "
            f"{requested_apps or '-'}); refusing to run the completeness "
            "gate against an empty scope"
        )
    # A source requested directly (UPDATED_SOURCES) with no requested app
    # using it still needs a human-readable owner list: every enabled app
    # that uses it.
    for source in requested_sources:
        if source in required and source not in apps_by_source:
            apps_by_source[source] = {
                app for app, sources in app_sources.items() if source in sources
            }
    return sorted(required), {
        source: sorted(apps) for source, apps in apps_by_source.items()
    }


def excluded_apps_for_missing(
    missing_required: list[dict[str, str]],
    required: list[str],
    environ: dict[str, str],
    app_sources: dict[str, set[str]],
) -> tuple[list[str], list[str]]:
    """Apps this run must exclude because their bundle is missing.

    Owner decision 2026-12-17: a missing required bundle excludes
    only the apps that use that source; unrelated apps in the same
    run still build and publish.  Returns ``(excluded, run_apps)``;
    the caller fails the job only when every run app is excluded
    (an empty publication must never go green).  Excluded legs stay
    in the matrix and fail on the missing bundle, so the existing
    excluded-pairs / release-notes / state machinery records them
    as not published and the next cycle retries them.
    """
    missing_sources = {entry["source"] for entry in missing_required}
    requested_apps = list(
        dict.fromkeys(
            _split_env_list(environ.get("UPDATED_APPS", ""))
            + _split_env_list(environ.get("APK_UPDATED_APPS", ""))
        )
    )
    if requested_apps:
        run_apps = requested_apps
    else:
        required_set = set(required)
        run_apps = sorted(
            app for app, sources in app_sources.items()
            if sources & required_set
        )
    excluded = sorted(
        app for app in run_apps
        if app_sources.get(app, set()) & missing_sources
    )
    return excluded, sorted(run_apps)


def _read_tool_failures() -> dict[str, dict]:
    """Per-source download-failure records from this job's resolver step.

    ``scripts/resolve_build_tools.py`` writes this file when a source's
    upstream tag cannot be resolved and no cached bundle exists; it is
    the evidence that an upstream is unreachable, as opposed to merely
    stale.  Absent or corrupt means "no evidence", never an error.
    """
    if not TOOL_FAILURES_FILE.is_file():
        return {}
    try:
        data = json.loads(TOOL_FAILURES_FILE.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def classify_known_missing(
    missing: list[dict[str, str]],
    covered: dict[str, set[str]],
    resolved_tags: dict[str, str],
    local_bundles: set[str],
    tool_failures: dict[str, dict],
) -> list[dict[str, str]]:
    """Missing sources that are permanently unavailable, not merely stale.

    A source is known-missing when all three hold: it was not resolved
    this run (absent from ``SOURCE_TAGS_JSON`` — the resolver skipped it
    because its upstream could not be reached), the cache holds no bundle
    for it at ANY tag, and no bundle was downloaded for it this run
    either.  There is no fallback anywhere, so the source is recorded
    (warning + failures file + the source-unavailable issue path) instead
    of failing runs that do not need it.  A run that DOES need it still
    fails closed via the required-sources gate.
    """
    known: list[dict[str, str]] = []
    for entry in missing:
        source = entry["source"]
        if source in resolved_tags:
            continue
        if covered.get(source):
            continue
        if source in local_bundles:
            continue
        reasons = (tool_failures.get(source) or {}).get("reasons") or []
        reason = reasons[0] if reasons else (
            "upstream tag could not be resolved this run and the cache "
            "holds no bundle for this source at any tag"
        )
        known.append(
            {"source": source, "tag": entry["tag"], "reason": reason}
        )
    return known


def _write_failures(
    missing: list[dict[str, str]],
    known_missing: list[dict[str, str]] | None = None,
    unrequired: list[dict[str, str]] | None = None,
    required: list[str] | None = None,
    excluded_apps: list[str] | None = None,
) -> None:
    payload: dict[str, Any] = {"cache_tag": CACHE_TAG, "missing_sources": missing}
    if required is not None:
        payload["required_sources"] = required
    if known_missing:
        payload["known_missing_sources"] = known_missing
    if unrequired:
        payload["unrequired_missing_sources"] = unrequired
    if excluded_apps:
        payload["excluded_apps"] = excluded_apps
    FAILURES_FILE.parent.mkdir(parents=True, exist_ok=True)
    temporary = FAILURES_FILE.with_name(f".{FAILURES_FILE.name}.part")
    temporary.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    temporary.replace(FAILURES_FILE)


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _existing_asset_matches(asset: Any, local_path: Path, token: str) -> bool | None:
    """Compare an already-cached asset's bytes with the local file.

    First-writer-wins meant a corrupt upload or a same-tag upstream
    re-release could never heal (W1-09/C2-08): the cached name was
    trusted forever.  Returns True when the bytes are identical, False
    when they provably differ, and None when the remote bytes could not
    be fetched for comparison (keep the cached copy in that case —
    deleting it on a transient network failure would lose the bundle).

    Audit M5: the comparison must use the asset's API URL
    (``asset.url``) with the same Accept header as the restore leg —
    ``browser_download_url`` of a DRAFT release asset does not
    reliably carry the Authorization header through the redirect to
    the signed download host, so the old leg silently degraded to
    "comparison not performed" in production.  Audit m-6: when the
    API exposes the asset's digest, compare digests instead of
    downloading the whole asset on every run.
    """
    # A starter asset is an interrupted upload; keeping it
    # "unverified" forever blocked healing.  It provably is not the
    # local bytes, so it is replaced like any differing asset.
    if isinstance(getattr(asset, "state", None), str) and asset.state != "uploaded":
        return False
    local_sha256 = _sha256_file(local_path)
    digest = getattr(asset, "digest", None)
    if isinstance(digest, str) and digest.startswith("sha256:"):
        return digest.split(":", 1)[1].casefold() == local_sha256
    url = getattr(asset, "url", None)
    if not isinstance(url, str) or not url.startswith("http"):
        url = getattr(asset, "browser_download_url", None)
    if not isinstance(url, str) or not url.startswith("http"):
        return None
    try:
        with tempfile.TemporaryDirectory() as tmp:
            fetched = Path(tmp) / "asset"
            headers = ["-H", "Accept: application/octet-stream"]
            config = ""
            if token:
                # AC-06: credentials via stdin config, never argv.
                headers.extend(["--config", "-"])
                config = f'header = "Authorization: token {token}"\n'
            cmd = ["curl", "-fsSL", "--retry", "3", *headers, url, "-o", str(fetched)]
            if subprocess.run(cmd, capture_output=True, check=False, input=config.encode()).returncode != 0:
                return None
            if fetched.stat().st_size != local_path.stat().st_size:
                return False
            return _sha256_file(fetched) == local_sha256
    except OSError as error:
        logging.warning("update_patch_bundle_cache: could not verify existing asset: %s", error)
        return None


def _download_asset_bytes(asset: Any, token: str) -> bytes | None:
    """Download one cached asset's bytes via its API URL.

    Same transport as the comparison leg of
    :func:`_existing_asset_matches` (API URL + ``Accept:
    application/octet-stream``; token via stdin config, never argv —
    AC-06).  Returns None when the bytes could not be fetched; the
    caller must treat that as "cannot verify", never as empty bytes.
    """
    url = getattr(asset, "url", None)
    if not isinstance(url, str) or not url.startswith("http"):
        url = getattr(asset, "browser_download_url", None)
    if not isinstance(url, str) or not url.startswith("http"):
        return None
    try:
        with tempfile.TemporaryDirectory() as tmp:
            fetched = Path(tmp) / "asset"
            headers = ["-H", "Accept: application/octet-stream"]
            config = ""
            if token:
                headers.extend(["--config", "-"])
                config = f'header = "Authorization: token {token}"\n'
            cmd = ["curl", "-fsSL", "--retry", "3", *headers, url, "-o", str(fetched)]
            if subprocess.run(cmd, capture_output=True, check=False, input=config.encode()).returncode != 0:
                return None
            return fetched.read_bytes()
    except OSError as error:
        logging.warning("update_patch_bundle_cache: could not download asset bytes: %s", error)
        return None


def legacy_backfill_manifests(
    release: Any,
    assets_by_source: dict[str, list[tuple[str, str, Any]]],
    effective_tags: dict[str, str],
    token: str,
    pruned_names: set[str] | None = None,
) -> list[dict[str, str]]:
    """FIRST-RUN TRUST backfill for manifest-less legacy tags (R7-B-03).

    A legacy cache tag (pre-W1-09, e.g. patch-bundle-cache-v1) can
    hold bundle files with no manifest asset.  Restore refuses such a
    bundle fail-closed, the completeness gate used to call it covered,
    and the normal backfill can only write manifests for files that
    were uploaded or comparison-verified THIS run — so a dead-upstream
    source whose bytes never appear locally could never get a manifest.
    This is the separate legacy path that breaks the deadlock: for a
    source whose effective tag holds bundle files but no manifest, it
    downloads the cached bundle assets, hashes them, and uploads a
    manifest asserting those hashes.

    Trust basis, stated loudly: the downloaded draft bytes are the
    ONLY copy — no upstream, no local file, no second download exists
    to verify them against.  The manifest is marked
    ``"first_run_trust": true`` and the upload is logged at warning
    level as FIRST-RUN TRUST, so no later reader mistakes it for a
    verified manifest.  This does NOT weaken the M6 eligibility rule
    for the normal path: the normal path runs first and still wins
    whenever local bytes exist (a manifest it wrote makes the tag
    non-candidate here).

    Only the source's effective tag is healed (the tag the gate
    checks and restore selects); older tags are pruned once the
    current tag is complete.  A tag is healed only when EVERY
    non-manifest asset at the tag downloads successfully — a partial
    download must never produce a manifest describing a subset, which
    restore would then refuse as incomplete.  Returns the healed
    ``[{"source", "tag"}]`` entries; healed manifests are appended to
    ``assets_by_source`` so the completeness gate sees them.
    """
    pruned = pruned_names or set()
    healed: list[dict[str, str]] = []
    for source_name in sorted(assets_by_source):
        tag = (effective_tags.get(source_name) or "").strip()
        if not tag or tag.casefold() == "latest": continue  # HQ-L-15
        entries = [
            (asset_name, asset_tag, asset_obj)
            for asset_name, asset_tag, asset_obj in assets_by_source[source_name]
            if asset_tag == tag and asset_name not in pruned
        ]
        if not entries:
            continue
        parsed_entries: list[tuple[str, str, Any]] = []
        has_bundle = False
        has_manifest = False
        usable = True
        for asset_name, _asset_tag, asset_obj in entries:
            parsed = parse_asset_name(asset_name)
            if not parsed:
                logging.error(
                    "  ❌ FIRST-RUN TRUST backfill for %s@%s: cannot parse "
                    "cached asset name %r; skipping",
                    source_name,
                    tag,
                    asset_name,
                )
                usable = False
                break
            _src, _tag, filename = parsed
            if filename == MANIFEST_FILENAME:
                has_manifest = True
            elif is_patch_bundle_file(filename):
                has_bundle = True
            parsed_entries.append((asset_name, filename, asset_obj))
        if not usable or has_manifest or not has_bundle:
            continue
        filenames = [filename for _name, filename, _obj in parsed_entries]
        if len(set(filenames)) != len(filenames) or any(
            not _is_safe_cache_filename(filename) for filename in filenames
        ):
            logging.error(
                "  ❌ FIRST-RUN TRUST backfill for %s@%s: duplicate or "
                "unsafe cached filenames %s; refusing to write a manifest",
                source_name,
                tag,
                sorted(filenames),
            )
            continue
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            downloaded: list[Path] = []
            failed: str | None = None
            for asset_name, filename, asset_obj in parsed_entries:
                if filename == MANIFEST_FILENAME:
                    continue
                if asset_obj is None:
                    # Uploaded this run but never got a manifest (its
                    # upload raced the manifest step, or the manifest
                    # upload failed): no remote object to download
                    # from, and the local file is the normal path's
                    # job, not this one's.
                    failed = asset_name
                    break
                data = _download_asset_bytes(asset_obj, token)
                if data is None:
                    failed = asset_name
                    break
                target = tmp_dir / filename
                target.write_bytes(data)
                downloaded.append(target)
            if failed is not None:
                logging.error(
                    "  ❌ FIRST-RUN TRUST backfill for %s@%s: could not "
                    "download cached asset %s; leaving the tag "
                    "manifest-less (the completeness gate will report "
                    "it uncovered)",
                    source_name,
                    tag,
                    failed,
                )
                continue
            if not downloaded:
                continue
            manifest = build_manifest(
                source_name, tag, downloaded, first_run_trust=True
            )
            manifest_path = tmp_dir / f"{source_name}-{MANIFEST_FILENAME}"
            manifest_path.write_text(
                json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )
            manifest_asset = make_asset_name(source_name, tag, MANIFEST_FILENAME)
            if upload_with_retry(release, manifest_path, manifest_asset):
                logging.warning(
                    "  ⚠️  FIRST-RUN TRUST manifest uploaded for %s@%s: "
                    "the manifest asserts sha256 of the cached draft "
                    "bytes because no local copy or independent "
                    "verification exists — the draft bytes are the ONLY "
                    "copy. Treat this bundle as untrusted-origin until "
                    "its upstream reappears and the bytes are "
                    "re-verified.",
                    source_name,
                    tag,
                )
                assets_by_source[source_name].append((manifest_asset, tag, None))
                healed.append({"source": source_name, "tag": tag})
            else:
                logging.error(
                    "  ❌ FIRST-RUN TRUST backfill for %s@%s: manifest "
                    "upload failed; leaving the tag manifest-less",
                    source_name,
                    tag,
                )
    return healed


def _local_cacheable_filenames(source_name: str) -> set[str] | None:
    """Cacheable filenames in the local tools dir for a source.

    None when the source has no local directory this run: completeness
    of the cached set at a tag cannot be verified, so the prune guard
    must stay conservative and keep the old bundle.
    """
    source_dir = TOOLS_DIR / source_name
    if not source_dir.is_dir():
        return None
    return {
        path.name
        for path in source_dir.iterdir()
        if path.is_file() and is_cacheable_tool_file(path.name)
    }


def build_manifest(
    source: str, tag: str, files: list[Path], first_run_trust: bool = False
) -> dict[str, Any]:
    """Integrity manifest for one source's cached files (S-07).

    Recorded at upload time so a later restore can verify that the
    bytes it downloaded are the bytes that were cached, instead of
    trusting a filename.

    ``first_run_trust`` (R7-B-03 legacy backfill only): the hashes
    assert the cached draft bytes themselves — the draft is the only
    copy and no independent verification exists.  The flag is recorded
    in the manifest so the trust basis survives the run that wrote it;
    restore ignores the extra key (it verifies hashes only).
    """
    entries = []
    for path in sorted(files, key=lambda item: item.name):
        data = path.read_bytes()
        entries.append(
            {
                "file": path.name,
                "sha256": hashlib.sha256(data).hexdigest(),
                "size": len(data),
            }
        )
    manifest: dict[str, Any] = {"source": source, "tag": tag, "files": entries}
    if first_run_trust:
        manifest["first_run_trust"] = True
        manifest["unverified"] = True  # HQ-M-18: never self-certified
    # HQ-H-15: manifest declares the REQUIRED bundle set it was built from.
    manifest["required_files"] = sorted(e["file"] for e in entries)
    return manifest



def _asset_sha256(asset) -> str | None:
    """Server-side sha256 of a release asset, when the API reports it."""
    digest = getattr(asset, "digest", None)
    if isinstance(digest, str) and digest.startswith("sha256:"):
        value = digest.split(":", 1)[1].casefold()
        if len(value) == 64 and all(
            char in "0123456789abcdef" for char in value
        ):
            return value
    return None


def _content_records(existing_assets, effective_tags, extra_records=()):
    """Logical-key records for the content manifest (dedup).

    One record per parseable non-manifest asset whose server digest
    is known, plus caller-supplied records for logical keys stored
    only via a canonical asset (deduped uploads skipped this run).
    Candidates for a digest are ordered current-tag copies first,
    then by name, so the canonical asset is a live bundle member
    rather than a stale copy prune would otherwise evict.
    """
    by_digest: dict[str, list[str]] = defaultdict(list)
    logicals: dict[str, tuple[str, int]] = {}
    for name, asset in existing_assets.items():
        if name == CONTENT_MANIFEST_FILENAME:
            continue
        if isinstance(getattr(asset, "state", None), str) and (
            asset.state != "uploaded"
        ):
            continue
        parsed = parse_asset_name(name)
        if not parsed or parsed[2] == MANIFEST_FILENAME:
            continue
        sha256 = _asset_sha256(asset)
        if sha256 is None:
            continue
        logicals[name] = (sha256, _safe_asset_size(asset))
        by_digest[sha256].append(name)
    for record in extra_records:
        logicals[record["logical"]] = (record["sha256"], record["size"])
        for candidate in record.get("candidates") or []:
            if candidate not in by_digest[record["sha256"]]:
                by_digest[record["sha256"]].append(candidate)

    def _candidate_key(name: str):
        parsed = parse_asset_name(name)
        current = bool(
            parsed and effective_tags.get(parsed[0]) == parsed[1]
        )
        return (0 if current else 1, name)

    return [
        {
            "logical": logical,
            "sha256": sha256,
            "size": size,
            "candidates": sorted(by_digest.get(sha256, []), key=_candidate_key),
        }
        for logical, (sha256, size) in sorted(logicals.items())
    ]


def plan_asset_cap_prune(existing_assets, effective_tags, cap, protected=()):
    """Asset names to delete so the draft fits the asset cap (P-22).

    Candidates are assets that cannot be a source's current bundle:
    unparseable names, sources with no effective tag, and non-current
    tags.  Current-tag assets are never candidates, so the cap can
    remain exceeded when only current bundles are left; the caller
    logs that state instead of deleting a live bundle.  Oldest
    uploads go first.
    """
    if cap <= 0 or len(existing_assets) <= cap:
        return []
    candidates = []
    protected = set(protected) | {CONTENT_MANIFEST_FILENAME}
    for name, asset in existing_assets.items():
        if name in protected:
            # Canonical content asset referenced by other logical
            # keys (refcount prune protection), or the content
            # manifest itself: never an eviction candidate.
            continue
        parsed = parse_asset_name(name)
        if parsed and effective_tags.get(parsed[0]) == parsed[1]:
            continue
        stamp = getattr(asset, "created_at", None) or getattr(
            asset, "updated_at", None
        )
        candidates.append((stamp.timestamp() if stamp else 0.0, name))
    candidates.sort()
    excess = len(existing_assets) - cap
    return [name for _stamp, name in candidates[:excess]]


def plan_intra_tag_prune(
    source: str,
    source_assets: list[tuple[str, str, Any]],
    tag: str,
    keep_filenames: set[str],
    protected=(),
) -> list[str]:
    """Asset names at ``tag`` that are not part of the current set.

    Historical CLI jars / patch bundles accumulate inside one tag:
    the producer uploads every cacheable file in ``tools/<source>/``
    and the old-tag prune only deletes whole non-current tags, so a
    source whose tag stops moving keeps every file it ever had
    (measured 2026-12-25: 358 of 493 draft assets, 8.84 GB, are
    non-current files inside current tags).  The asset-count cap
    cannot shed them either — cap candidates are non-current tags
    only, and every source already sits at exactly one tag.

    A filename in ``keep_filenames`` (the verified local set) and
    the manifest itself are kept.  A legacy raw-named duplicate of a
    kept filename is pruned only when the canonical encoded asset
    for that filename is also present, so the sole copy of a kept
    file is never deleted.  Callers must only execute this plan
    after the tag's manifest describes exactly ``keep_filenames``:
    restore verifies the downloaded set against the manifest
    fail-closed, so deleting a manifest-listed file (or leaving an
    unlisted one) makes the bundle unrestorable until healed.
    """
    present_names = {asset_name for asset_name, _tag, _obj in source_assets}
    doomed: list[str] = []
    for asset_name, asset_tag, _obj in source_assets:
        if asset_tag != tag or asset_name in set(protected):
            # Refcount-protected canonical content asset: other
            # logical keys resolve to these bytes.
            continue
        parsed = parse_asset_name(asset_name)
        if not parsed:
            continue
        filename = parsed[2]
        if filename == MANIFEST_FILENAME:
            continue
        if filename not in keep_filenames:
            doomed.append(asset_name)
        elif asset_name != make_asset_name(source, tag, filename) and (
            make_asset_name(source, tag, filename) in present_names
        ):
            doomed.append(asset_name)
    return doomed


def _sync_content_manifest(
    release,
    existing_assets,
    pruned_names,
    effective_tags,
    extra_records,
    token,
    repository,
    assets_by_source,
    assets_before,
    bytes_before,
) -> bool:
    """Rebuild and upload the content manifest when it changed.

    Entries cover every surviving logical asset with a known server
    digest plus this run's deduped/uploaded logical keys.  An
    unchanged manifest is not re-uploaded (no churn, no probe).
    Replacement deletes the old asset first; readers in that window
    fall back to legacy names (dual-read), so there is no
    cache-miss storm.  Returns True when a new manifest was
    uploaded.  Legacy duplicate copies are never deleted here.
    """
    surviving = {
        name: asset
        for name, asset in existing_assets.items()
        if name not in pruned_names
    }
    records = _content_records(surviving, effective_tags, extra_records)
    manifest = build_content_manifest(records)
    entries = manifest["entries"]
    if not entries:
        logging.info(
            "Content manifest: no digest-known logical keys; "
            "skipping (legacy asset names only)"
        )
        return False
    stats = content_manifest_stats(entries)
    payload = (
        json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True)
        + "\n"
    ).encode("utf-8")

    existing = existing_assets.get(CONTENT_MANIFEST_FILENAME)
    if existing is not None and CONTENT_MANIFEST_FILENAME not in pruned_names:
        raw = _download_asset_bytes(existing, token)
        current = parse_content_manifest(raw) if raw is not None else None
        if current == entries:
            logging.info(
                "Content manifest unchanged: %d logical key(s), "
                "%d distinct digest(s), %d duplicate entr(ies) "
                "(%d duplicate byte(s) still stored as legacy copies)",
                stats["entries"],
                stats["digests"],
                stats["duplicate_entries"],
                stats["duplicate_bytes"],
            )
            return False

    with tempfile.TemporaryDirectory() as manifest_dir:
        manifest_path = Path(manifest_dir) / CONTENT_MANIFEST_FILENAME
        manifest_path.write_bytes(payload)
        if existing is not None:
            try:
                existing.delete_asset()
            except Exception as e:
                logging.warning(
                    "Failed to replace content manifest %s: %s",
                    CONTENT_MANIFEST_FILENAME,
                    e,
                )
                return False
        if not upload_with_retry(
            release, manifest_path, CONTENT_MANIFEST_FILENAME
        ):
            logging.error(
                "  ❌ Content manifest upload failed; readers keep "
                "using legacy asset names (dual-read fallback)"
            )
            return False
    new_logical = {
        record["logical"]
        for record in extra_records
        if record["logical"] not in surviving
    }
    assets_after = (
        len(surviving)
        + len(new_logical)
        + (0 if existing is not None else 1)
    )
    bytes_after = (
        sum(_safe_asset_size(asset) for asset in surviving.values())
        + sum(
            record["size"]
            for record in extra_records
            if record["logical"] in new_logical
            and record["candidates"][:1] == [record["logical"]]
        )
        + len(payload)
        - (_safe_asset_size(existing) if existing is not None else 0)
    )
    logging.info(
        "  ⬆️  Uploaded content manifest: %d logical key(s) -> "
        "%d distinct digest(s); %d duplicate entr(ies), "
        "%d duplicate byte(s) still stored as legacy copies "
        "(not deleted in dual-read stage); draft assets "
        "%d -> ~%d, bytes %d -> ~%d",
        stats["entries"],
        stats["digests"],
        stats["duplicate_entries"],
        stats["duplicate_bytes"],
        assets_before,
        assets_after,
        bytes_before,
        bytes_after,
    )

    # Real-run proof, only when the manifest changed and the
    # workflow opted in: restore the smallest bundle that resolves
    # at least one file through the content manifest, into a temp
    # dir.  Failure is loud but not fatal -- legacy copies remain
    # and readers fall back to them; legacy deletion stays blocked
    # until this proof passes in a real run.
    if os.environ.get("PATCH_BUNDLE_CONTENT_MANIFEST_PROBE") == "1":
        manifested = {
            (source, tag)
            for source, source_assets in assets_by_source.items()
            for asset_name, tag, _obj in source_assets
            if asset_name not in pruned_names
            for parsed in [parse_asset_name(asset_name)]
            if parsed and parsed[2] == MANIFEST_FILENAME
        }
        totals: dict[tuple[str, str], int] = defaultdict(int)
        deduped_sources: set[tuple[str, str]] = set()
        for logical, entry in entries.items():
            parsed = parse_asset_name(logical)
            if not parsed:
                continue
            key = (parsed[0], parsed[1])
            totals[key] += entry["size"]
            if entry["asset"] != logical:
                deduped_sources.add(key)
        candidates = sorted(
            (totals[key], key)
            for key in deduped_sources & manifested
        )
        if not candidates:
            logging.warning(
                "  ⚠️ Content-manifest probe skipped: no manifested "
                "bundle resolves through the content manifest yet"
            )
        else:
            _total, (probe_source, probe_tag) = candidates[0]
            with tempfile.TemporaryDirectory() as probe_dir:
                restored, restored_tag = restore_cached_bundle_with_tag(
                    probe_source,
                    Path(probe_dir),
                    repository=repository,
                    token=token,
                )
            if restored and restored_tag == probe_tag:
                logging.info(
                    "  ✅ Content-manifest probe: restored %s@%s "
                    "via content manifest + legacy fallback "
                    "(%d file(s): %s)",
                    probe_source,
                    probe_tag,
                    len(restored),
                    ", ".join(restored),
                )
            else:
                logging.error(
                    "  ❌ Content-manifest probe FAILED for %s@%s "
                    "(restored=%s tag=%s); legacy copies must not "
                    "be deleted",
                    probe_source,
                    probe_tag,
                    restored,
                    restored_tag,
                )
    return True


def main() -> int:
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    repository = os.environ.get("GITHUB_REPOSITORY", "").strip()
    if not token or not repository:
        # Fail loudly (RC-C V-A9): a green skip leaves the cache
        # stale and the completeness gate un-run.
        logging.error("GITHUB_TOKEN or GITHUB_REPOSITORY not set; cannot update patch bundle cache")
        return 1

    gh = _get_github(token)
    if not gh:
        logging.error("PyGithub not available; cannot update patch bundle cache")
        return 1

    try:
        repo = gh.get_repo(repository)
    except Exception as e:
        # Fail loudly (AO-SCR-04): returning 0 here would leave the
        # cache un-updated AND the completeness gate un-run while the
        # job stays green — exactly the silent-staleness failure this
        # script exists to prevent.
        logging.error("Could not access repository %s: %s", repository, e)
        return 1

    release = find_cache_release(repo, create=True)
    if not release:
        logging.error("Could not obtain draft cache release; cannot update patch bundle cache")
        return 1

    # Determine tags for sources
    try:
        resolved_tags = json.loads(os.environ.get("SOURCE_TAGS_JSON", "{}"))
    except (json.JSONDecodeError, TypeError) as e:
        # Fail closed (RC-C V-A12): a corrupt value silently becoming
        # {} makes _effective_tag fall back to stale last-tags values
        # and the completeness gate pass at the old tags.
        logging.error("SOURCE_TAGS_JSON is not valid JSON: %s", e)
        return 1
    if not isinstance(resolved_tags, dict):
        logging.error("SOURCE_TAGS_JSON must be a JSON object")
        return 1
    last_tags = _read_last_tags()

    existing_assets = {asset.name: asset for asset in release.get_assets()}
    uploaded_count = 0

    # W2-46: the cache tag must follow the shared naming standard,
    # and the cache footprint is accounted in the run record.
    if not cache_policy.validate_cache_tag(CACHE_TAG):
        logging.error(
            "Patch bundle cache tag %r violates the cache key naming standard",
            CACHE_TAG,
        )
        return 1
    _accounting = cache_policy.account_sizes(
        [
            (asset.name, _safe_asset_size(asset))
            for asset in existing_assets.values()
        ],
        lambda name: (parse_asset_name(name) or (None,))[0],
    )
    logging.info(
        "Patch bundle cache footprint: %d asset(s), %d byte(s)",
        _accounting["count"],
        _accounting["total_bytes"],
    )

    # Assets grouped by source: source -> list of (asset_name, tag, asset_obj)
    assets_by_source: dict[str, list[tuple[str, str, Any]]] = defaultdict(list)
    for asset in existing_assets.values():
        parsed = parse_asset_name(asset.name)
        if parsed:
            src, tag, _ = parsed
            assets_by_source[src].append((asset.name, tag, asset))

    def _effective_tag(source_name: str) -> str:
        return (
            str(resolved_tags.get(source_name) or "").strip()
            or str(last_tags.get(source_name) or "").strip()
        )

    # PDCA P-22: enforce the asset-count cap before uploading, so a
    # draft at the 1,000-asset release limit sheds stale bundles
    # instead of failing every upload with file_count 422.
    _cap = cache_policy.CACHE_DRAFTS["patch-bundle"].max_assets()
    _effective = {
        source: _effective_tag(source) for source in configured_sources()
    }
    # Content dedup (dual-read stage): canonical assets referenced
    # by other logical keys are prune-protected by refcount, and a
    # digest already stored under any logical key is not uploaded
    # again.  Legacy duplicate copies are kept until restore via
    # the content manifest is proven in a real run.
    _initial_records = _content_records(existing_assets, _effective)
    _initial_entries = build_content_manifest(_initial_records)["entries"]
    protected_assets: set[str] = cache_policy.protected_content_assets(
        _initial_entries
    )
    digest_index: dict[str, list[str]] = defaultdict(list)
    for _record in _initial_records:
        for _candidate in _record["candidates"]:
            if _candidate not in digest_index[_record["sha256"]]:
                digest_index[_record["sha256"]].append(_candidate)
    deduped_records: list[dict[str, Any]] = []
    uploaded_records: list[dict[str, Any]] = []
    _assets_before = _accounting["count"]
    _bytes_before = _accounting["total_bytes"]
    for _name in plan_asset_cap_prune(
        existing_assets, _effective, _cap, protected_assets
    ):
        try:
            existing_assets[_name].delete_asset()
            del existing_assets[_name]
            logging.info("  \U0001f5d1\ufe0f  Pruned over-cap cached bundle: %s", _name)
        except Exception as e:
            logging.warning("Failed to prune over-cap asset %s: %s", _name, e)
    if _cap and len(existing_assets) > _cap:
        logging.warning(
            "Patch bundle cache still holds %d asset(s) over the %d "
            "asset cap; only current-tag bundles remain",
            len(existing_assets), _cap,
        )
    assets_by_source = defaultdict(list)
    for asset in existing_assets.values():
        parsed = parse_asset_name(asset.name)
        if parsed:
            src, tag, _ = parsed
            assets_by_source[src].append((asset.name, tag, asset))

    uploaded_files: dict[str, list[Path]] = defaultdict(list)
    # Audit M6: files whose cached bytes were comparison-VERIFIED
    # this run (match is True).  A manifest may only assert sha256
    # for files uploaded this run or verified here — never for files
    # whose comparison could not be performed.
    verified_files: dict[str, set[str]] = defaultdict(set)
    # Audit m-5: assets deleted for replacement whose re-upload has
    # not (yet) succeeded; a failure leaves the source cache-incomplete
    # and must be logged at error level.
    replaced_assets: set[str] = set()
    if not TOOLS_DIR.is_dir():
        logging.warning(
            "Tools directory %s does not exist; nothing to upload", TOOLS_DIR
        )
    else:
        for source_dir in source_dirs_to_cache(TOOLS_DIR, configured_sources()):
            source_name = source_dir.name
            tag = _effective_tag(source_name)
            if not tag or tag.casefold() == "latest":
                logging.error("No resolvable tag for %s; skipping (no 'latest' fallback, HQ-L-15)", source_name); continue

            # Find files to cache
            for file_path in source_dir.iterdir():
                if not file_path.is_file() or not is_cacheable_tool_file(file_path.name):
                    continue
                # 2026-12-11: corrupt local bytes (e.g. from a damaged
                # Actions cache) must never enter the draft cache,
                # where the manifest would certify them as verified.
                from src.patch_bundle_cache import verify_tool_file_bytes

                if not verify_tool_file_bytes(file_path):
                    logging.error(
                        "  ❌ Local tool file %s is structurally corrupt; "
                        "refusing to upload it to the cache",
                        file_path,
                    )
                    continue

                asset_name = make_asset_name(source_name, tag, file_path.name)
                if asset_name in existing_assets:
                    # Verify the cached bytes instead of trusting the
                    # name forever (W1-09/C2-08): identical bytes are a
                    # true cache hit; provably different bytes (corrupt
                    # upload, same-tag upstream re-release) are replaced
                    # so the cache can heal.
                    match = _existing_asset_matches(
                        existing_assets[asset_name], file_path, token
                    )
                    if match is True:
                        verified_files[source_name].add(file_path.name)
                        logging.info(
                            "  ⏭️  Already cached (bytes verified identical): %s",
                            asset_name,
                        )
                        continue
                    if match is None:
                        # Audit M5: "comparison not performed" is NOT a
                        # verified hit and must not be logged as one.
                        logging.warning(
                            "  ⚠️  Could not compare cached asset %s with "
                            "the local file; keeping the cached copy "
                            "UNVERIFIED this run",
                            asset_name,
                        )
                        continue
                    logging.warning(
                        "  ⚠️  Cached asset %s differs from the local file; "
                        "replacing it",
                        asset_name,
                    )
                    try:
                        existing_assets[asset_name].delete_asset()
                        replaced_assets.add(asset_name)
                    except Exception as e:
                        logging.warning(
                            "Failed to delete stale asset %s: %s", asset_name, e
                        )
                        continue
                    assets_by_source[source_name] = [
                        entry
                        for entry in assets_by_source[source_name]
                        if entry[0] != asset_name
                    ]

                # Content dedup: upload only when this digest is not
                # already stored under another logical key.  The
                # local sha256 is computed here, so a skipped upload
                # is byte-verified, and the logical key is recorded
                # in the content manifest pointing at the canonical
                # asset (which becomes prune-protected).
                local_sha256 = _sha256_file(file_path)
                local_size = file_path.stat().st_size
                canonical_candidates = [
                    name
                    for name in digest_index.get(local_sha256, [])
                    if name != asset_name and name not in replaced_assets
                ]
                if canonical_candidates:
                    canonical = canonical_candidates[0]
                    protected_assets.add(canonical)
                    verified_files[source_name].add(file_path.name)
                    deduped_records.append(
                        {
                            "logical": asset_name,
                            "sha256": local_sha256,
                            "size": local_size,
                            "candidates": canonical_candidates,
                        }
                    )
                    assets_by_source[source_name].append(
                        (asset_name, tag, None)
                    )
                    replaced_assets.discard(asset_name)
                    logging.info(
                        "  ♻️  Dedup: %s already stored as %s "
                        "(sha256 %s); skipping duplicate upload",
                        asset_name,
                        canonical,
                        local_sha256,
                    )
                    continue

                logging.info("  ⬆️  Uploading patch bundle to draft release: %s", asset_name)
                if upload_with_retry(release, file_path, asset_name):
                    uploaded_count += 1
                    replaced_assets.discard(asset_name)
                    assets_by_source[source_name].append((asset_name, tag, None))
                    uploaded_files[source_name].append(file_path)
                    uploaded_records.append(
                        {
                            "logical": asset_name,
                            "sha256": local_sha256,
                            "size": local_size,
                            "candidates": [asset_name],
                        }
                    )
                    if asset_name not in digest_index[local_sha256]:
                        digest_index[local_sha256].append(asset_name)
                elif asset_name in replaced_assets:
                    logging.error(
                        "  ❌ Re-upload of %s failed after the stale asset "
                        "was deleted: source %s is CACHE-INCOMPLETE until "
                        "a later run restores it",
                        asset_name,
                        source_name,
                    )

    # Prune older tags for each source so only the newest version remains in draft release
    pruned_names: set[str] = set()
    for source_name, source_assets in assets_by_source.items():
        # Find the newest tag among assets
        current_tag = _effective_tag(source_name)
        if not current_tag:
            continue
        present_at_tag = {
            parsed[2]
            for asset_name, asset_tag, _obj in source_assets
            if asset_tag == current_tag
            for parsed in [parse_asset_name(asset_name)]
            if parsed
        }
        local_names = _local_cacheable_filenames(source_name)
        if (
            current_tag not in {tag for _name, tag, _obj in source_assets}
            or not any(is_patch_bundle_file(name) for name in present_at_tag)
            or local_names is None
            or not local_names.issubset(present_at_tag)
        ):
            # The current tag's bundle never completely made it into
            # the cache (its download/upload failed this run, or only a
            # stray non-bundle file such as a lone CLI jar landed).
            # Pruning now would delete the source's LAST complete
            # bundle and the completeness gate below would only report
            # the wreckage (AO-SCR-03, hole closed by W1-11/C3-03):
            # keep the old assets and let the gate fail.
            logging.warning(
                "  ⚠️  Source %s has no complete cached bundle at current "
                "tag %s; skipping prune so its previous bundle survives",
                source_name,
                current_tag,
            )
            continue

        for asset_name, asset_tag, asset_obj in source_assets:
            if asset_tag != current_tag and asset_obj is not None:
                if asset_name in protected_assets:
                    # Canonical content asset: other logical keys
                    # resolve to these bytes (refcount protection).
                    logging.info(
                        "  ♻️  Keeping canonical content asset %s "
                        "(referenced by other logical keys)",
                        asset_name,
                    )
                    continue
                try:
                    asset_obj.delete_asset()
                    pruned_names.add(asset_name)
                    logging.info("  🗑️  Pruned outdated cached bundle: %s", asset_name)
                except Exception as e:
                    logging.warning("Failed to prune %s: %s", asset_name, e)

    # Intra-tag stale files: assets at the current tag that are not
    # in the local current set (historical jars/bundles carried in
    # tools/<source>/ by the Actions cache; download_all_tools now
    # prunes that directory to the wanted set, so they show up here
    # as extras).  They can only be deleted once the tag's manifest
    # describes exactly the local set — restore is fail-closed on
    # any set mismatch — so candidate sources are forced into the
    # manifest rewrite below and pruned after it succeeds.  The
    # completeness guard mirrors the old-tag prune: without a
    # complete local bundle present at the tag, nothing is deleted.
    intra_tag_candidates: dict[str, tuple[str, set[str]]] = {}
    for source_name, source_assets in assets_by_source.items():
        tag = _effective_tag(source_name)
        if not tag or tag.casefold() == "latest":
            continue
        local_names = _local_cacheable_filenames(source_name)
        if not local_names or not any(
            is_patch_bundle_file(name) for name in local_names
        ):
            continue
        present_at_tag = {
            parsed[2]
            for asset_name, asset_tag, _obj in source_assets
            if asset_tag == tag
            for parsed in [parse_asset_name(asset_name)]
            if parsed
        }
        if not local_names.issubset(present_at_tag):
            continue
        if plan_intra_tag_prune(
            source_name, source_assets, tag, local_names, protected_assets
        ):
            intra_tag_candidates[source_name] = (tag, local_names)

    # Integrity manifests (S-07): for every source whose files changed
    # this run, record the sha256 of the full local file set at its tag
    # so a later restore can verify downloaded bytes instead of
    # trusting filenames.  Restore now verifies fail-closed against
    # this manifest (W1-09), so a source whose files were all already
    # cached but which has no manifest asset yet must get one too —
    # otherwise its bundle would become unrestorable forever.
    manifest_sources = set(uploaded_files)
    # A manifest that still lists intra-tag stale files must be
    # rewritten to the local set before those files can be pruned,
    # even when nothing was uploaded this run.
    manifest_sources.update(intra_tag_candidates)
    manifest_uploaded: set[str] = set()
    if TOOLS_DIR.is_dir():
        for source_dir in sorted(TOOLS_DIR.iterdir()):
            if not source_dir.is_dir():
                continue
            tag = _effective_tag(source_dir.name) or "latest"
            manifest_asset = make_asset_name(
                source_dir.name, tag, MANIFEST_FILENAME
            )
            if manifest_asset in existing_assets:
                continue
            if not _local_cacheable_filenames(source_dir.name):
                continue
            # Audit M3: only backfill a manifest when the cache
            # actually holds at least one patch-bundle asset for this
            # source at this tag.  Backfilling for a source whose
            # uploads all failed (or never happened) creates a
            # manifest-only tag that shadows complete older bundles.
            cached_at_tag = {
                parsed[2]
                for asset_name, asset_tag, _obj in assets_by_source.get(
                    source_dir.name, []
                )
                if asset_tag == tag
                for parsed in [parse_asset_name(asset_name)]
                if parsed and parsed[2] != MANIFEST_FILENAME
            }
            if cached_at_tag:
                manifest_sources.add(source_dir.name)
    with tempfile.TemporaryDirectory() as manifest_dir:
        for source_name in sorted(manifest_sources):
            files = uploaded_files.get(source_name, [])
            tag = _effective_tag(source_name)
            if not tag or tag.casefold() == "latest":
                logging.error("No resolvable tag for %s; skipping manifest (HQ-L-15)", source_name); continue
            source_dir = TOOLS_DIR / source_name
            local_files = [
                path
                for path in sorted(source_dir.iterdir())
                if path.is_file() and is_cacheable_tool_file(path.name)
            ] if source_dir.is_dir() else files
            # The manifest must describe the bundle as cached, not as
            # downloaded: a file whose upload failed this run is not in
            # the cache, and listing it would make every later restore
            # fail verification against a manifest the cache can never
            # satisfy.
            present_at_tag = {
                parsed[2]
                for asset_name, asset_tag, _obj in assets_by_source.get(
                    source_name, []
                )
                if asset_tag == tag
                for parsed in [parse_asset_name(asset_name)]
                if parsed
            }
            if present_at_tag:
                local_files = [
                    path for path in local_files if path.name in present_at_tag
                ]
            # Audit M6: the manifest is the trust root of the restore;
            # it may only assert sha256 for files whose cached bytes
            # were uploaded this run or comparison-verified this run.
            eligible = {path.name for path in uploaded_files.get(source_name, [])}
            eligible |= verified_files.get(source_name, set())
            local_files = [
                path for path in local_files if path.name in eligible
            ]
            _required_set = {p.name for p in (sorted(source_dir.iterdir()) if source_dir.is_dir() else []) if p.is_file() and is_cacheable_tool_file(p.name)}
            if _required_set and {p.name for p in local_files} != _required_set:
                logging.error("  ❌ Manifest for %s@%s would be incomplete: required %s vs eligible %s; not normalizing a partial bundle (HQ-H-15)", source_name, tag, sorted(_required_set), sorted(p.name for p in local_files)); continue
            if not local_files:
                # Audit M3: never upload an empty manifest (the
                # restore parser rejects empty file lists, so an empty
                # manifest would make the source permanently
                # unrestorable) and never describe files whose cached
                # bytes are unverified.
                logging.warning(
                    "  ⚠️  Skipping manifest for %s@%s: no uploaded or "
                    "verified files to describe",
                    source_name,
                    tag,
                )
                continue
            manifest = build_manifest(source_name, tag, local_files)
            manifest_path = Path(manifest_dir) / f"{source_name}-{MANIFEST_FILENAME}"
            manifest_path.write_text(
                json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )
            manifest_asset = make_asset_name(source_name, tag, MANIFEST_FILENAME)
            stale = existing_assets.get(manifest_asset)
            if stale is not None:
                try:
                    stale.delete_asset()
                except Exception as e:
                    logging.warning("Failed to replace manifest %s: %s", manifest_asset, e)
                    continue
            if upload_with_retry(release, manifest_path, manifest_asset):
                manifest_uploaded.add(source_name)
                logging.info("  ⬆️  Uploaded cache manifest: %s", manifest_asset)
                # R7-B-03: the completeness gate below reads
                # assets_by_source, so a manifest uploaded this run
                # must be recorded here — otherwise the gate would
                # report the tag manifest-less right after healing it.
                assets_by_source[source_name].append((manifest_asset, tag, None))

    # Execute the intra-tag prune only where the manifest now
    # describes exactly the local set: either it was rewritten above,
    # or the existing manifest already does (a previous run rewrote
    # it but a delete failed — this is the self-heal).  In every
    # other case (manifest rewrite skipped because a local file
    # could not be comparison-verified, manifest unreadable, set
    # divergence) the stale assets stay: deleting a manifest-listed
    # file would make the bundle unrestorable, while keeping them
    # only costs space.  A failed delete after a manifest rewrite
    # leaves extras the next run retries the same way; restore
    # stays fail-closed in between, never installs wrong bytes.
    for source_name, (tag, local_names) in sorted(
        intra_tag_candidates.items()
    ):
        if source_name not in manifest_uploaded:
            manifest_asset = existing_assets.get(
                make_asset_name(source_name, tag, MANIFEST_FILENAME)
            )
            raw = (
                _download_asset_bytes(manifest_asset, token)
                if manifest_asset is not None
                else None
            )
            parsed = (
                _parse_manifest(raw, source_name, tag)
                if raw is not None
                else None
            )
            if parsed is None or set(parsed) != local_names:
                logging.warning(
                    "  ⚠️  Keeping intra-tag stale assets for %s@%s: "
                    "manifest does not describe exactly the local set",
                    source_name,
                    tag,
                )
                continue
        doomed = plan_intra_tag_prune(
            source_name,
            assets_by_source[source_name],
            tag,
            local_names,
            protected_assets,
        )
        objects = {
            asset_name: asset_obj
            for asset_name, _tag, asset_obj in assets_by_source[source_name]
        }
        for asset_name in doomed:
            asset_obj = objects.get(asset_name)
            if asset_obj is None:
                logging.warning(
                    "  ⚠️  Cannot prune intra-tag stale asset %s: "
                    "no asset object this run",
                    asset_name,
                )
                continue
            try:
                asset_obj.delete_asset()
                pruned_names.add(asset_name)
                existing_assets.pop(asset_name, None)
                logging.info(
                    "  🗑️  Pruned intra-tag stale cached file: %s",
                    asset_name,
                )
            except Exception as e:
                logging.warning(
                    "Failed to prune intra-tag stale asset %s: %s",
                    asset_name,
                    e,
                )

    # R7-B-03 legacy backfill: manifest-less tags whose bytes never
    # appear locally (dead upstream) get a FIRST-RUN TRUST manifest
    # from the cached draft bytes.  The normal path above runs first
    # and still wins whenever local bytes exist.
    effective_tags = {
        source: _effective_tag(source) for source in configured_sources()
    }
    legacy_backfill_manifests(
        release, assets_by_source, effective_tags, token, pruned_names
    )

    _sync_content_manifest(
        release,
        existing_assets,
        pruned_names,
        effective_tags,
        deduped_records + uploaded_records,
        token,
        repository,
        assets_by_source,
        _assets_before,
        _bytes_before,
    )

    logging.info("✅ Patch bundle cache update complete (%d new asset(s) uploaded).", uploaded_count)

    # Sources for which a bundle was downloaded this run (evidence for
    # the known-missing classification below: a source with a local
    # bundle failed on the upload path, not on its upstream).
    local_sources_with_bundles: set[str] = set()
    if TOOLS_DIR.is_dir():
        for source_dir in TOOLS_DIR.iterdir():
            if not source_dir.is_dir():
                continue
            if any(
                path.is_file() and is_cacheable_tool_file(path.name)
                for path in source_dir.iterdir()
            ):
                local_sources_with_bundles.add(source_dir.name)

    # Completeness gate (M-25/R-06), scope-aware (H): the cache is the
    # fallback that keeps every configured source buildable when its
    # upstream disappears.  A source missing from the final population
    # must fail loudly here instead of being discovered weeks later,
    # when the upstream is already gone — but only when THIS run needs
    # it.  Before this change the gate required every configured source
    # on every run, so one permanently-unavailable source (hoo-dles:
    # upstream 403 "Repository access blocked", no bundle cached
    # anywhere) failed even single-app probes that never use it
    # (run #14, twitch-android-tv).
    #
    # R7-B-03: coverage requires a manifest as well as bundle files —
    # a manifest-less tag is unrestorable (restore refuses it
    # fail-closed), so it must be reported uncovered BY NAME, not
    # counted as covered.
    covered: dict[str, set[str]] = defaultdict(set)
    manifested: dict[str, set[str]] = defaultdict(set)
    for source_name, source_assets in assets_by_source.items():
        for asset_name, asset_tag, _asset_obj in source_assets:
            if asset_name in pruned_names:
                continue
            parsed = parse_asset_name(asset_name)
            if not parsed:
                continue
            if is_patch_bundle_file(parsed[2]):
                covered[source_name].add(asset_tag)
            elif parsed[2] == MANIFEST_FILENAME:
                manifested[source_name].add(asset_tag)
    all_missing = find_uncovered_sources(
        sorted(effective_tags), covered, effective_tags, manifested
    )
    try:
        required, apps_by_source = determine_required_sources(
            sorted(effective_tags), dict(os.environ)
        )
    except RuntimeError as e:
        logging.error("Cannot determine this run's required patch sources: %s", e)
        return 1
    required_set = set(required)
    missing_required = [
        entry for entry in all_missing if entry["source"] in required_set
    ]
    missing_unrequired = [
        entry for entry in all_missing if entry["source"] not in required_set
    ]
    known_missing = classify_known_missing(
        all_missing,
        covered,
        resolved_tags,
        local_sources_with_bundles,
        _read_tool_failures(),
    )
    excluded_apps: list[str] = []
    run_apps: list[str] = []
    if missing_required:
        try:
            excluded_apps, run_apps = excluded_apps_for_missing(
                missing_required, required, dict(os.environ),
                load_app_sources(),
            )
        except RuntimeError as e:
            logging.error("Cannot determine excluded apps: %s", e)
            return 1
    if all_missing:
        _write_failures(
            missing_required, known_missing, missing_unrequired, required,
            excluded_apps,
        )
    for entry in known_missing:
        logging.warning(
            "  ⚠️  Known-missing source %s: %s (tag %s); recorded in %s and "
            "tracked by the source-unavailable issue path — it does not fail "
            "runs that do not need it",
            entry["source"],
            entry["reason"],
            entry["tag"] or "<unresolved>",
            FAILURES_FILE,
        )
    for entry in missing_unrequired:
        if entry.get("reason") == "no-manifest":
            logging.warning(
                "  ⚠️  Configured source %s has bundle files at tag %s but "
                "NO cache-manifest.json, so the bundle is unrestorable "
                "(restore refuses manifest-less bundles); no app in "
                "this run uses it, skipping (recorded in %s)",
                entry["source"],
                entry["tag"] or "<unresolved>",
                FAILURES_FILE,
            )
        else:
            logging.warning(
                "  ⚠️  Configured source %s has no cached bundle at tag %s, but no "
                "app in this run uses it; skipping (recorded in %s)",
                entry["source"],
                entry["tag"] or "<unresolved>",
                FAILURES_FILE,
            )
    if missing_required:
        for entry in missing_required:
            apps = apps_by_source.get(entry["source"]) or excluded_apps
            if entry.get("reason") == "no-manifest":
                logging.error(
                    "  ❌ App(s) %s need patch source %s, which has bundle "
                    "files at tag %s but NO cache-manifest.json — the "
                    "bundle is unrestorable (restore refuses "
                    "manifest-less bundles) and the legacy backfill "
                    "could not heal it",
                    ", ".join(apps) if apps else "<unknown>",
                    entry["source"],
                    entry["tag"] or "<unresolved>",
                )
            else:
                logging.error(
                    "  ❌ App(s) %s need patch source %s, which has no cached bundle "
                    "at tag %s",
                    ", ".join(apps) if apps else "<unknown>",
                    entry["source"],
                    entry["tag"] or "<unresolved>",
                )
        if run_apps and set(excluded_apps) < set(run_apps):
            # Owner decision 2026-12-17: exclude only the apps that
            # need the missing bundle; unrelated apps still publish.
            # The excluded legs remain in the matrix and fail on the
            # missing bundle, so excluded-pairs/state recording and
            # next-cycle retry work through the existing machinery.
            logging.warning(
                "Patch bundle cache is incomplete for %d required "
                "source(s); excluding app(s) %s from this run and "
                "continuing with the rest. See %s",
                len(missing_required),
                ", ".join(excluded_apps) or "<none>",
                FAILURES_FILE,
            )
        else:
            logging.error(
                "Patch bundle cache is incomplete for this run: %d required "
                "source(s) have no bundle asset and every app in this "
                "run needs one. See %s",
                len(missing_required),
                FAILURES_FILE,
            )
            return 1
    if all_missing:
        logging.info(
            "Patch bundle cache is incomplete for unrequired sources only; continuing."
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())


# HQ-M-25: script-level lock for shared draft mutations.
import contextlib, fcntl
@contextlib.contextmanager
def draft_lock(path=pathlib.Path(".patch-bundle-cache.lock") if False else None):
    import pathlib as _pl
    p = path or _pl.Path(os.getenv("PATCH_BUNDLE_CACHE_LOCK", ".patch-bundle-cache.lock"))
    with p.open("w") as fh:
        fcntl.flock(fh, fcntl.LOCK_EX); yield; fcntl.flock(fh, fcntl.LOCK_UN)
def was_pruned(name: str, prune_state: set) -> bool:
    """HQ-M-25: backup --restore must not resurrect pruned assets."""
    return name in prune_state
