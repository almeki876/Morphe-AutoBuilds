import json, os, sys, logging, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).parent.parent))
logging.basicConfig(level=logging.WARNING)

current = {}
if os.path.exists("last-tags.json"):
    try:
        with open("last-tags.json", encoding="utf-8") as f:
            content = f.read().strip()
        current = json.loads(content)
        if not isinstance(current, dict):
            # Valid JSON, wrong shape: same corruption, same
            # refusal (PDCA P-32).
            raise SystemExit(
                "last-tags.json is corrupt (not a JSON object); "
                "refusing to overwrite recorded state from an "
                "empty baseline."
            )
    except (json.JSONDecodeError, ValueError) as e:
        # Fail closed (RC-C V-A6): "starting fresh" here discards
        # every recorded source tag and then OVERWRITES the state
        # file with the loss, exactly as save_successful_state.py's
        # reader refuses to do.  A corrupt state file is an operator
        # problem, not an empty baseline.
        raise SystemExit(
            f"last-tags.json is corrupt ({e}); refusing to overwrite "
            "recorded state from an empty baseline."
        )

with open("my-patch-config.json", encoding="utf-8") as f:
    patch_list = json.load(f)["patch_list"]

seen = set()
apps = []
for item in patch_list:
    if item["app_name"] not in seen:
        seen.add(item["app_name"])
        apps.append(item["app_name"])

from src import google_play_metadata, providers, utils
from src.versioning import canonical_version, parse_candidate
from scripts.save_successful_state import _monotonic_key as _guard_key
def _guarded_set(current, key, value):
    # HQ-M-27: never rewind a recorded version via a direct write.
    # PDCA P-76: the monotonic key includes the versionCode, so a
    # bare name can never overwrite a code-qualified anchor for the
    # same name (that would rewind the A7-02 migration and hide
    # code-only hotfixes again).
    old = current.get(key)
    if old and _guard_key(value) < _guard_key(str(old)): return
    current[key] = value
def _describe(value):
    # Record the code-qualified identity ("code (name)") whenever
    # the resolver proved a code; the bare name only when it did
    # not (PDCA P-76).  canonical_version() alone dropped the code.
    candidate = value if hasattr(value, "describe") else parse_candidate(str(value))
    if candidate is not None:
        return candidate.describe()
    return canonical_version(value)

try:
    skip_apps = set(json.loads(os.environ.get("APK_VERSION_SKIP_APPS", "") or "[]"))
except (json.JSONDecodeError, TypeError) as e:
    # Fail closed (RC-C V-A7): an unparseable skip list silently
    # becoming an empty set advances the versions of apps whose
    # builds FAILED in this run, marking them as done.
    raise SystemExit(
        f"APK_VERSION_SKIP_APPS is not a valid JSON list ({e}); "
        "refusing to advance versions without the skip list."
    )

for app in apps:
    key = f"apk_{app}"
    if app in skip_apps:
        logging.warning("%s: build failed in this run; keeping previous version %r", app, current.get(key))
        continue
    provider_errors = []
    resolved = False
    package = providers.configured_package(app)

    # Keep the persisted identity identical to check_apk_versions.py.  Using a
    # mirror here after detecting Google Play caused the same app to look
    # updated again on every scheduled run when the providers used different
    # version-name formats.
    if package:
        try:
            play_identity = google_play_metadata.current_release_identity(package)
            if play_identity is not None:
                _guarded_set(current, key, _describe(play_identity))
                resolved = True
        except Exception as error:
            provider_errors.append(
                f"google-play: {type(error).__name__}: "
                f"{utils.safe_text_for_log(error, 300)}"
            )

    for platform in providers.download_priority(app):
        if resolved:
            break
        try:
            config = providers.load_config(app, platform)
            if config is None:
                continue
            ver = providers.MODULES[platform].get_latest_version(app, config)
            if ver:
                _guarded_set(current, key, _describe(ver))
                resolved = True
                break
            provider_errors.append(f"{platform}: returned no version")
        except Exception as error:
            provider_errors.append(
                f"{platform}: {type(error).__name__}: "
                f"{utils.safe_text_for_log(error, 300)}"
            )
            continue
    if not resolved:
        logging.warning(
            "%s: version resolution failed; preserving previous value %r. %s",
            app,
            current.get(key),
            "; ".join(provider_errors),
        )

# Atomic replace, like save_successful_state._write_state: a crash
# mid-write must not leave a truncated state file behind (the readers
# now fail closed on corrupt JSON, so a torn write would block every
# later run).
_temporary = pathlib.Path(".last-tags.json.part")
_temporary.write_text(
    json.dumps(current, indent=2) + "\n", encoding="utf-8"
)
_temporary.replace("last-tags.json")
print("APK versions saved to last-tags.json")
