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
import sys
import tempfile
from collections import defaultdict
from pathlib import Path
from typing import Any

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
if str(REPOSITORY_ROOT) not in sys.path:
    sys.path.insert(0, str(REPOSITORY_ROOT))

from src.patch_bundle_cache import (
    CACHE_TAG,
    _get_github,
    find_cache_release,
    is_cacheable_tool_file,
    is_patch_bundle_file,
    make_asset_name,
    parse_asset_name,
    upload_with_retry,
)

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
TOOLS_DIR = Path(os.getenv("TOOLS_DIR", "tools"))
STATE_FILE = Path("last-tags.json")
PATCH_CONFIG_FILE = Path("my-patch-config.json")
TOOL_FAILURES_FILE = Path("build-metadata") / "tool-download-failures.json"
FAILURES_FILE = Path("build-metadata") / "cache-population-failures.json"
MANIFEST_FILENAME = "cache-manifest.json"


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


def find_uncovered_sources(
    configured: list[str],
    covered: dict[str, set[str]],
    tags: dict[str, str],
) -> list[dict[str, str]]:
    """Configured sources with no bundle asset at their resolved tag.

    ``covered`` maps a source name to the set of tags for which the
    cache holds at least one patch-bundle file.  A source whose tag
    could not be resolved cannot be verified either and is reported
    as uncovered.
    """
    missing: list[dict[str, str]] = []
    for source in configured:
        tag = tags.get(source, "")
        if not tag or tag not in covered.get(source, set()):
            missing.append({"source": source, "tag": tag})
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
) -> None:
    payload: dict[str, Any] = {"cache_tag": CACHE_TAG, "missing_sources": missing}
    if required is not None:
        payload["required_sources"] = required
    if known_missing:
        payload["known_missing_sources"] = known_missing
    if unrequired:
        payload["unrequired_missing_sources"] = unrequired
    FAILURES_FILE.parent.mkdir(parents=True, exist_ok=True)
    temporary = FAILURES_FILE.with_name(f".{FAILURES_FILE.name}.part")
    temporary.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    temporary.replace(FAILURES_FILE)


def build_manifest(source: str, tag: str, files: list[Path]) -> dict[str, Any]:
    """Integrity manifest for one source's cached files (S-07).

    Recorded at upload time so a later restore can verify that the
    bytes it downloaded are the bytes that were cached, instead of
    trusting a filename.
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
    return {"source": source, "tag": tag, "files": entries}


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

    uploaded_files: dict[str, list[Path]] = defaultdict(list)
    if not TOOLS_DIR.is_dir():
        logging.warning(
            "Tools directory %s does not exist; nothing to upload", TOOLS_DIR
        )
    else:
        for source_dir in sorted(TOOLS_DIR.iterdir()):
            if not source_dir.is_dir():
                continue
            source_name = source_dir.name
            tag = _effective_tag(source_name)
            if not tag:
                # Fallback: check if any file has version or use "latest"
                tag = "latest"

            # Find files to cache
            for file_path in source_dir.iterdir():
                if not file_path.is_file() or not is_cacheable_tool_file(file_path.name):
                    continue

                asset_name = make_asset_name(source_name, tag, file_path.name)
                if asset_name in existing_assets:
                    logging.info("  ⏭️  Already cached in draft release: %s", asset_name)
                    continue

                logging.info("  ⬆️  Uploading patch bundle to draft release: %s", asset_name)
                if upload_with_retry(release, file_path, asset_name):
                    uploaded_count += 1
                    assets_by_source[source_name].append((asset_name, tag, None))
                    uploaded_files[source_name].append(file_path)

    # Prune older tags for each source so only the newest version remains in draft release
    pruned_names: set[str] = set()
    for source_name, source_assets in assets_by_source.items():
        # Find the newest tag among assets
        current_tag = _effective_tag(source_name)
        if not current_tag:
            continue
        if current_tag not in {tag for _name, tag, _obj in source_assets}:
            # The current tag's bundle never made it into the cache
            # (its download/upload failed this run).  Pruning now
            # would delete the source's LAST good bundle and the
            # completeness gate below would only report the wreckage
            # (AO-SCR-03): keep the old assets and let the gate fail.
            logging.warning(
                "  ⚠️  Source %s has no cached bundle at current tag %s; "
                "skipping prune so its previous bundle survives",
                source_name,
                current_tag,
            )
            continue

        for asset_name, asset_tag, asset_obj in source_assets:
            if asset_tag != current_tag and asset_obj is not None:
                try:
                    asset_obj.delete_asset()
                    pruned_names.add(asset_name)
                    logging.info("  🗑️  Pruned outdated cached bundle: %s", asset_name)
                except Exception as e:
                    logging.warning("Failed to prune %s: %s", asset_name, e)

    # Integrity manifests (S-07): for every source whose files changed
    # this run, record the sha256 of the full local file set at its tag
    # so a later restore can verify downloaded bytes instead of
    # trusting filenames.
    with tempfile.TemporaryDirectory() as manifest_dir:
        for source_name, files in sorted(uploaded_files.items()):
            tag = _effective_tag(source_name) or "latest"
            source_dir = TOOLS_DIR / source_name
            local_files = [
                path
                for path in sorted(source_dir.iterdir())
                if path.is_file() and is_cacheable_tool_file(path.name)
            ] if source_dir.is_dir() else files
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
                logging.info("  ⬆️  Uploaded cache manifest: %s", manifest_asset)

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
    covered: dict[str, set[str]] = defaultdict(set)
    for source_name, source_assets in assets_by_source.items():
        for asset_name, asset_tag, _asset_obj in source_assets:
            if asset_name in pruned_names:
                continue
            parsed = parse_asset_name(asset_name)
            if parsed and is_patch_bundle_file(parsed[2]):
                covered[source_name].add(asset_tag)
    effective_tags = {
        source: _effective_tag(source) for source in configured_sources()
    }
    all_missing = find_uncovered_sources(
        sorted(effective_tags), covered, effective_tags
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
    if all_missing:
        _write_failures(
            missing_required, known_missing, missing_unrequired, required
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
        logging.warning(
            "  ⚠️  Configured source %s has no cached bundle at tag %s, but no "
            "app in this run uses it; skipping (recorded in %s)",
            entry["source"],
            entry["tag"] or "<unresolved>",
            FAILURES_FILE,
        )
    if missing_required:
        for entry in missing_required:
            apps = apps_by_source.get(entry["source"]) or []
            logging.error(
                "  ❌ App(s) %s need patch source %s, which has no cached bundle "
                "at tag %s",
                ", ".join(apps) if apps else "<unknown>",
                entry["source"],
                entry["tag"] or "<unresolved>",
            )
        logging.error(
            "Patch bundle cache is incomplete for this run: %d required "
            "source(s) have no bundle asset. See %s",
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
