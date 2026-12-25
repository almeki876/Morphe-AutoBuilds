"""Resolve every sources/*.json patch tag and the shared tools cache key."""

from __future__ import annotations

import ast
import hashlib
import importlib.util
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

# NOTE: scripts.check_upstream_sources is imported lazily, never
# at module level.  It pulls in the src package (curl_cffi /
# PyGithub via src/__init__.py), and this script runs in the
# download-tools job before dependencies are installed; the
# tool_pins() path must stay importable without src.  The lazy
# module __getattr__ keeps iter_sources / resolve_source_tag
# patchable as module attributes without importing src eagerly.
_LAZY_UPSTREAM_NAMES = ("iter_sources", "resolve_source_tag")


def __getattr__(name: str):
    if name in _LAZY_UPSTREAM_NAMES:
        from scripts import check_upstream_sources

        return getattr(check_upstream_sources, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")

STATE_FILE = Path("last-tags.json")


def _read_last_tags() -> dict[str, str]:
    if not STATE_FILE.is_file():
        return {}
    try:
        data = json.loads(STATE_FILE.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as e:
        # Fail closed (RC-E E-CORE-1): a corrupt state file read as {}
        # silently re-resolves every source from scratch and can feed
        # a persist that loses the recorded tags.
        raise RuntimeError(
            f"last-tags.json is corrupt ({e}); refusing to treat "
            "recorded state as empty."
        ) from e
    if not isinstance(data, dict):
        raise RuntimeError("last-tags.json is not a JSON object")
    return {k: str(v) for k, v in data.items() if isinstance(v, str)}


# Values that name a moving target rather than a release.  Accepting
# one as a "resolved" tag would poison everything derived from it:
# the tools cache key would claim a pinned input set that is not
# pinned, and the recorded source_tags would describe nothing.
MOVING_SELECTORS = {"latest", "main", "master", "head", "develop", "trunk"}


def resolve_all(environ: dict[str, str]) -> dict[str, str]:
    # Module globals first so tests can patch the attributes;
    # otherwise the lazy __getattr__ imports the real functions.
    iter_sources = globals().get("iter_sources") or __getattr__("iter_sources")
    resolve_source_tag = globals().get(
        "resolve_source_tag"
    ) or __getattr__("resolve_source_tag")

    raw = environ.get("SOURCE_TAGS_JSON", "").strip()
    supplied = json.loads(raw) if raw else {}
    if not isinstance(supplied, dict):
        raise ValueError("SOURCE_TAGS_JSON must be a JSON object")
    sources = list(iter_sources())
    known_names = {str(source["name"]) for source in sources}
    unknown = sorted(set(supplied) - known_names)
    if unknown:
        raise ValueError(
            "SOURCE_TAGS_JSON names source(s) that are not configured: "
            + ", ".join(unknown)
        )
    for name, value in supplied.items():
        if str(value).strip().lower() in MOVING_SELECTORS:
            raise ValueError(
                f"SOURCE_TAGS_JSON for source '{name}' is the moving "
                f"selector {value!r}, not a resolved release tag"
            )
    last_tags = _read_last_tags()
    # A contents:write pre-job may supply the draft-cache tag map
    # (this job's contents:read token cannot see draft releases).
    # CACHED_BUNDLE_TAGS_KNOWN=false, or no supplied map and a failed
    # listing, means "unknown" -- never "no cached bundle exists".
    cached_bundle_tags: dict[str, str] | None = None
    cached_listing_known = False
    supplied_cached = environ.get("CACHED_BUNDLE_TAGS_JSON", "").strip()
    if supplied_cached:
        parsed_cached = json.loads(supplied_cached)
        if not isinstance(parsed_cached, dict):
            raise ValueError("CACHED_BUNDLE_TAGS_JSON must be a JSON object")
        cached_bundle_tags = {
            str(k): str(v) for k, v in parsed_cached.items() if str(v).strip()
        }
        cached_listing_known = (
            environ.get("CACHED_BUNDLE_TAGS_KNOWN", "").strip().lower()
            == "true"
        )
    resolved = {}
    unresolved_sources = {}
    for source in sources:
        name = str(source["name"])
        try:
            tag = str(supplied.get(name) or resolve_source_tag(source)).strip()
        except Exception as error:
            if cached_bundle_tags is None:
                try:
                    from src import patch_bundle_cache
                    (
                        cached_bundle_tags,
                        cached_listing_known,
                    ) = patch_bundle_cache.get_cached_bundle_tags_with_status()
                except Exception:
                    cached_bundle_tags = {}
                    cached_listing_known = False
            cached_tag = str(cached_bundle_tags.get(name) or "").strip()
            if not cached_tag and not cached_listing_known:
                # Listing failed (e.g. draft invisible to this job's
                # token): fall back to the last recorded tag rather
                # than dropping the source as uncached.
                recorded = str(last_tags.get(name) or "").strip()
                if recorded and recorded.casefold() not in MOVING_SELECTORS:
                    print(
                        f"WARNING: source '{name}' upstream resolution "
                        f"failed ({error}) and the draft bundle cache "
                        "could not be listed from this job; using last "
                        f"recorded tag '{recorded}'",
                        file=sys.stderr,
                    )
                    tag = recorded
                    pin = _load_tool_manifest().tool_for_repo(
                        str(source.get("owner") or ""),
                        str(source.get("repo") or ""),
                    )
                    if pin is not None and tag != pin.version:
                        tag = pin.version
                    resolved[name] = tag
                    continue
            if cached_tag and cached_tag.casefold() in MOVING_SELECTORS:
                # The cached-tag fallback must enforce the same ban the
                # front door applies to supplied tags (W1-10/C3-02):
                # a moving selector recorded here would poison the
                # tools cache key and the recorded source_tags.
                print(
                    f"WARNING: skipping source '{name}': upstream release "
                    f"could not be resolved ({error}) and the cached bundle "
                    f"tag '{cached_tag}' is a moving selector, not a "
                    "resolved release tag",
                    file=sys.stderr,
                )
                unresolved_sources[name] = {
                    "source": name,
                    "reasons": [
                        f"Upstream release could not be resolved: {error}; "
                        f"cached bundle tag '{cached_tag}' is a moving "
                        "selector and cannot be used as a pin"
                    ],
                }
                continue
            if cached_tag:
                print(
                    f"INFO: source '{name}' upstream resolution failed ({error}); "
                    f"using cached tag '{cached_tag}' from draft release",
                    file=sys.stderr,
                )
                tag = cached_tag
            else:
                cache_note = (
                    "no cached bundle exists in draft release"
                    if cached_listing_known
                    else "the draft bundle cache could not be listed "
                    "from this job and no last recorded tag exists"
                )
                print(
                    f"WARNING: skipping source '{name}': upstream release could not be resolved ({error}) and {cache_note}",
                    file=sys.stderr,
                )
                unresolved_sources[name] = {
                    "source": name,
                    "reasons": [
                        f"Upstream release could not be resolved: {error}; "
                        f"{cache_note}"
                    ],
                }
                continue
        if not tag:
            print(
                f"WARNING: skipping source '{name}': no release tag found",
                file=sys.stderr,
            )
            unresolved_sources[name] = {
                "source": name,
                "reasons": ["No release tag found"],
            }
            continue
        # A manifest-pinned patch source (paresh-patches) must not
        # resolve past its verified pin, even when SOURCE_TAGS_JSON
        # supplies the newer upstream tag: the download gate refuses
        # the unpinned bundle and the completeness gate then fails
        # the whole run (2026-12-16 23:00 cycle).  The pin moves
        # only after the pin auto-follow records it (P-19).
        pin = _load_tool_manifest().tool_for_repo(
            str(source.get("owner") or ""), str(source.get("repo") or "")
        )
        if pin is not None and tag != pin.version:
            print(
                f"INFO: source '{name}': tag {tag} is not the verified "
                f"tools-manifest pin {pin.version}; holding at the pin",
                file=sys.stderr,
            )
            tag = pin.version
        resolved[name] = tag

    if unresolved_sources:
        metadata_dir = Path("build-metadata")
        metadata_dir.mkdir(parents=True, exist_ok=True)
        failures_file = metadata_dir / "tool-download-failures.json"
        existing = {}
        if failures_file.is_file():
            try:
                existing = json.loads(failures_file.read_text(encoding="utf-8"))
            except Exception:
                existing = {}
        existing.update(unresolved_sources)
        failures_file.write_text(json.dumps(existing, indent=2), encoding="utf-8")

    if not resolved:
        raise RuntimeError("could not resolve patch tag for any source")
    return resolved


def _load_tool_manifest():
    """Load ``src/tool_manifest.py`` by file path, never via the package.

    ``from src import tool_manifest`` executes ``src/__init__.py``,
    which imports ``curl_cffi`` and ``PyGithub`` at package level.
    This script runs in the download-tools job *before* the
    dependencies step installs them, so the package import raised
    ``ModuleNotFoundError: No module named 'curl_cffi'`` and killed
    run #21 at the resolve step (batch N).  ``tool_manifest.py``
    itself imports only the standard library, so loading the file
    directly is safe and keeps this early step dependency-free.
    The module is registered under a standalone name so repeated
    calls reuse the same loaded copy.
    """
    module_name = "_tool_manifest_standalone"
    loaded = sys.modules.get(module_name)
    if loaded is not None:
        return loaded
    manifest_file = Path(__file__).resolve().parent.parent / "src" / "tool_manifest.py"
    spec = importlib.util.spec_from_file_location(module_name, manifest_file)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load tool manifest module from {manifest_file}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module


def tool_pins() -> dict[str, str]:
    """The repo-pinned tool versions from tools-manifest.json.

    These are build inputs exactly like the patch tags: a CLI or
    APKEditor change must bust the tools cache, and the resolved tool
    set must be part of the run's record (audit M-14/M-16/M-23).  A
    broken manifest raises here so the run stops before anything is
    built with unverified tools.
    """
    tool_manifest = _load_tool_manifest()

    return tool_manifest.pinned_versions()


def cache_key(config_hash: str, resolved: dict) -> str:
    encoded = json.dumps(resolved, sort_keys=True, separators=(",", ":")).encode()
    digest = hashlib.sha256(encoded).hexdigest()[:20]
    return f"build-tools-{config_hash}-{digest}"


def key_material(resolved: dict[str, str], pins: dict[str, str]) -> dict:
    """Everything the tools cache key commits to: patch tags + tool pins.

    ``__manifest_digest__`` (P-39) commits to the pinned asset
    digests themselves, not only tool versions, so a same-version
    digest change busts the exact-hit tools cache instead of
    serving stale bytes forever.
    """
    tool_manifest = _load_tool_manifest()
    return {
        **resolved,
        "__tools__": pins,
        "__manifest_digest__": tool_manifest.manifest_digest(),
    }


def pinned_build_tools_version() -> str:
    """The pinned Android build-tools version (RC7-02).

    Read by AST from ``src/apk_identity.py`` — never imported: this
    script runs in the download-tools job *before* the dependencies
    step installs them, and importing ``src`` would pull in
    ``curl_cffi`` (batch N).  A missing or non-string constant fails
    the run instead of silently recording nothing.
    """
    source = (
        Path(__file__).resolve().parent.parent
        / "src"
        / "apk_identity.py"
    ).read_text(encoding="utf-8")
    for node in ast.walk(ast.parse(source)):
        if (
            isinstance(node, ast.Assign)
            and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name)
            and node.targets[0].id == "PINNED_BUILD_TOOLS_VERSION"
            and isinstance(node.value, ast.Constant)
            and isinstance(node.value.value, str)
            and node.value.value.strip()
        ):
            return node.value.value.strip()
    raise RuntimeError(
        "src/apk_identity.py does not define PINNED_BUILD_TOOLS_VERSION"
    )


def main() -> int:
    resolved = resolve_all(dict(os.environ))
    pins = tool_pins()
    key = cache_key(os.getenv("CONFIG_HASH", ""), key_material(resolved, pins))
    # RC7-02: the pinned build-tools version joins the run record
    # (step summary + tool_versions output) AFTER the key is computed.
    # It is a record, not cache-key material: the tools cache holds
    # downloaded patch tools, while build-tools comes from the runner
    # image — recording it must not bust the tools cache.
    pins["build-tools"] = pinned_build_tools_version()
    output = os.getenv("GITHUB_OUTPUT")
    if not output:
        raise RuntimeError("GITHUB_OUTPUT is required")
    with Path(output).open("a", encoding="utf-8") as handle:
        handle.write(f"resolved_tags={json.dumps(resolved, separators=(',', ':'))}\n")
        handle.write(f"tool_versions={json.dumps(pins, separators=(',', ':'))}\n")
        handle.write(f"cache-key={key}\n")

    print("Resolved tags:")
    for name, tag in sorted(resolved.items()):
        print(f"  {name}: {tag}")
    print("Pinned tools:")
    for name, version in pins.items():
        print(f"  {name}: {version}")
    print(f"Cache key: {key}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
