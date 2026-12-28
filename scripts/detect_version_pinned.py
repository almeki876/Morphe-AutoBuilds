"""
Run the CLI's list-versions for each app x patch bundle and detect
apps that have a recommended version (i.e. are not "Any").

Output: writes the following to GITHUB_OUTPUT
  version_pinned_apps   = ["youtube","youtube-music",...]  apps pinned on every leg (skip APK monitoring)
  free_version_apps     = [...]                            apps to monitor for APK updates
  lookup_failed_apps    = [...]                            apps whose lookup failed (treated as free)
  version_pinned_legs   = ["youtube:morphe",...]           pinned legs, per (app, source)
  free_version_legs     = [...]                            monitored legs, per (app, source)

A recommended version exists = the patches require a specific version
  -> a newer base APK is irrelevant -> skip APK monitoring

No recommended version (Any) = all versions supported
  -> a base APK update requires a rebuild -> monitor for APK updates

Robustness design:
  * A lookup failure for one app/source must not drag down the results
    for other apps (previously an exception crashed the whole script,
    every already-classified pinned app was lost, all apps became APK
    monitoring targets, and that contributed to timeouts)
  * Bundles with no version constraint, such as universal patches, are
    treated as Any
  * Output is always written in a finally block, even on error or abort
"""
import json, os, pathlib, signal, sys, logging
sys.path.insert(0, str(pathlib.Path(__file__).parent.parent))
logging.basicConfig(level=logging.INFO, format='%(levelname)s: %(message)s')

from src import utils

TOOLS_DIR   = pathlib.Path("tools")
SOURCES_DIR = pathlib.Path("sources")
APPS_DIR    = pathlib.Path("apps")
APP_METADATA_DIR = pathlib.Path("app-metadata")

# Exception meaning "the version constraint could not be determined".
# Falls back to the generic Exception when unavailable.
LookupErrorType = getattr(utils, "SupportedVersionLookupError", Exception)
# "No patch supports this package" is an answer, not a failed
# lookup: classify it unsupported, never free/Any.
UnsupportedErrorType = getattr(utils, "UnsupportedPackageError", ())


def get_source_tool_name(source_name: str) -> str:
    """Get the tools/ directory name from the first entry of sources/<source>.json."""
    source_file = SOURCES_DIR / f"{source_name}.json"
    if source_file.exists():
        try:
            data = json.loads(source_file.read_text(encoding="utf-8"))
            if isinstance(data, list) and data:
                return data[0].get("name", source_name)
        except Exception as e:
            logging.warning(f"{source_file} の解析に失敗: {type(e).__name__}: {e}")
    return source_name


def find_cli_and_bundle(tool_name: str):
    """Find the CLI jar and patch bundle under tools/<tool_name>/ (mirrors __main__.py)."""
    source_dir = TOOLS_DIR / tool_name
    if not source_dir.exists():
        return None, None

    files = list(source_dir.iterdir())

    # is_morphe detection (same logic as __main__.py; decide by file
    # extension, because depending on the "morphe-cli" string would
    # misclassify if the upstream repository were renamed)
    is_morphe = any("morphe" in f.name.lower() and f.suffix == ".jar" for f in files)
    if not is_morphe:
        is_morphe = any(f.suffix == ".mpp" for f in files)

    reseam_bundle = utils.find_file(files, suffix=".reseam")
    if reseam_bundle is not None:
        cli = utils.find_file(files, prefix="reseam-")
        bundle = reseam_bundle
    elif is_morphe:
        cli = utils.find_morphe_cli(files)
        bundle = (
            utils.find_file(files, contains="patches", suffix=".mpp")
            or utils.find_file(files, suffix=".mpp")
        )
    else:
        cli = utils.find_file(files, contains="revanced-cli", suffix=".jar")
        bundle = (
            utils.find_file(files, contains="patches", suffix=".rvp")
            or utils.find_file(files, contains="patches", suffix=".mpp")
            or utils.find_file(files, suffix=".mpp")
            or utils.find_file(files, contains="patches", suffix=".jar")
        )

    return cli, bundle


def get_package(app_name: str) -> str | None:
    """Get the package name from apps/*/<app>.json, or failing that
    app-metadata/<app>.json.

    Apps such as claude / countdown-widget that have no provider config
    and carry their package only in app-metadata would, if only apps/
    were checked, be treated as "package unknown" and thus as supporting
    all versions, entering APK update detection despite being pinned to
    a recommended version (scheduled run of 2026-12-12).
    """
    if APPS_DIR.is_dir():
        for platform_dir in sorted(APPS_DIR.iterdir()):
            config_path = platform_dir / f"{app_name}.json"
            if config_path.exists():
                try:
                    package = json.loads(
                        config_path.read_text(encoding="utf-8")
                    ).get("package")
                except Exception as error:
                    logging.warning(
                        "unreadable provider config %s: %s",
                        config_path, error)
                    continue
                if package:
                    return package
    metadata_path = APP_METADATA_DIR / f"{app_name}.json"
    if metadata_path.exists():
        try:
            return json.loads(
                metadata_path.read_text(encoding="utf-8")
            ).get("package")
        except Exception as error:
            logging.warning(
                "unreadable app metadata %s: %s", metadata_path, error)
            return None
    return None


def classify_legs(
    app_name: str, sources: list[str]
) -> dict[str, tuple[str, bool]]:
    """
    Classify per (app, source) and return
    {source: ("pinned" | "free" | "unsupported", lookup_failed)}. Never raises.

    PDCA P-38: classification is correctly per leg. Previously, "if a
    recommended version was found for any source, the whole app was
    pinned", so for apps mixing a pinned source with an Any source, APK
    updates on the Any leg went undetected.
    """
    package = get_package(app_name)
    if not package:
        logging.warning(f"{app_name}: package 不明 → APK監視対象として扱う")
        return {source: ("free", True) for source in sources}

    legs: dict[str, tuple[str, bool]] = {}
    for source in sources:
        try:
            tool_name = get_source_tool_name(source)
            cli, bundle = find_cli_and_bundle(tool_name)
            if not cli or not bundle:
                logging.warning(f"{app_name} ({source}): CLI or bundle 未発見 → スキップ")
                legs[source] = ("free", True)
                continue

            versions = utils.get_supported_version(package, str(cli), str(bundle))
        except UnsupportedErrorType as e:
            logging.warning(
                f"{app_name} ({source}): 対応パッチなし ({e}) → unsupported"
            )
            legs[source] = ("unsupported", False)
            continue
        except LookupErrorType as e:
            # No version constraint (universal, etc.), or the output
            # could not be interpreted
            logging.warning(
                f"{app_name} ({source}): 推奨バージョン判定不可 ({e}) → Any として扱う"
            )
            legs[source] = ("free", True)
            continue
        except Exception as e:
            logging.warning(
                f"{app_name} ({source}): 想定外のエラー {type(e).__name__}: {e} → Any として扱う"
            )
            legs[source] = ("free", True)
            continue

        if versions:
            logging.info(f"✅ {app_name} ({source}): 推奨バージョンあり → APK監視スキップ")
            legs[source] = ("pinned", False)
        else:
            logging.info(f"   {app_name} ({source}): Any（全バージョン対応）→ APK監視対象")
            legs[source] = ("free", False)
    return legs


def classify_app(app_name: str, sources: list[str]) -> tuple[str, bool]:
    """
    Return the app-level summary ("pinned" | "free" | "unsupported", lookup_failed).

    An app may be excluded from APK monitoring only when every leg is
    proven pinned. If even one leg is free or undetermined, fall back
    to free (= monitor for APK updates). That only adds monitoring; it
    never fails in the direction of losing update detection.
    """
    return aggregate_legs(classify_legs(app_name, sources))


def aggregate_legs(legs: dict[str, tuple[str, bool]]) -> tuple[str, bool]:
    """Single app-level aggregation shared by classify_app and main.

    unsupported-only -> unsupported (never monitored/dispatched);
    pinned+unsupported -> pinned; any free leg -> free so its
    monitoring is kept.
    """
    kinds = [kind for kind, _f in legs.values()]
    if legs and all(kind == "unsupported" for kind in kinds):
        return "unsupported", False
    if legs and all(kind in ("pinned", "unsupported")
                    for kind in kinds) and "pinned" in kinds:
        return "pinned", False
    return "free", any(failed for _kind, failed in legs.values())


def write_outputs(pinned_apps, free_apps, failed_apps, pinned_legs=None, free_legs=None, unsupported_legs=None, unsupported_apps=None):
    values = {
        "version_pinned_apps": pinned_apps,
        "free_version_apps": free_apps,
        "lookup_failed_apps": failed_apps,
        # PDCA P-38: leg-level truth alongside the app-level summary,
        # as "app:source" strings for downstream matrix selection.
        "version_pinned_legs": pinned_legs or [],
        "free_version_legs": free_legs or [],
        "unsupported_legs": unsupported_legs or [],
        "unsupported_apps": unsupported_apps or [],
    }
    github_output = os.environ.get("GITHUB_OUTPUT")
    if github_output:
        with open(github_output, "a", encoding="utf-8") as f:
            for key, val in values.items():
                f.write(f"{key}={json.dumps(val, ensure_ascii=False)}\n")
    else:
        for key, val in values.items():
            print(f"{key}={json.dumps(val, ensure_ascii=False)}")


def main() -> int:
    # Even on a stop request from the runner (timeout / cancel), keep
    # the output by going through the finally block
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))

    with open("my-patch-config.json", encoding="utf-8") as f:
        patch_list = json.load(f)["patch_list"]

    app_sources: dict[str, list[str]] = {}
    for item in patch_list:
        srcs = app_sources.setdefault(item["app_name"], [])
        if item["source"] not in srcs:
            srcs.append(item["source"])

    pinned_apps: list[str] = []
    free_apps: list[str] = []
    failed_apps: list[str] = []
    pinned_legs: list[str] = []
    free_legs: list[str] = []
    unsupported_legs: list[str] = []
    unsupported_apps: list[str] = []

    try:
        for app_name, sources in app_sources.items():
            legs = classify_legs(app_name, sources)
            for source, (kind, _failed) in legs.items():
                target = {"pinned": pinned_legs, "free": free_legs}.get(
                    kind, unsupported_legs)
                target.append(f"{app_name}:{source}")
            # App-level summary: pinned only when every leg is proven
            # pinned (see classify_app).  An app whose every leg is
            # unsupported is neither monitored (free) nor a lookup
            # failure: no patch supports it, so monitoring can only
            # dispatch a build that fails at download (capcut).
            kind, failed = aggregate_legs(legs)
            if kind == "unsupported":
                unsupported_apps.append(app_name)
            elif kind == "pinned":
                pinned_apps.append(app_name)
            else:
                free_apps.append(app_name)
                if failed:
                    failed_apps.append(app_name)
    finally:
        # Put unprocessed apps (on abort) on the free side to prevent
        # gaps in monitoring
        done = set(pinned_apps) | set(free_apps) | set(unsupported_apps)
        for app_name in app_sources:
            if app_name not in done:
                free_apps.append(app_name)
                failed_apps.append(app_name)

        logging.info(f"推奨バージョンあり（APK監視スキップ）: {pinned_apps}")
        logging.info(f"全バージョン対応（APK監視対象）:       {free_apps}")
        if failed_apps:
            print(f"::warning::推奨バージョン判定に失敗し Any 扱いにしたアプリ: {failed_apps}")
        write_outputs(pinned_apps, free_apps, failed_apps, pinned_legs, free_legs, unsupported_legs, unsupported_apps)
    return 0


if __name__ == "__main__":
    sys.exit(main())
