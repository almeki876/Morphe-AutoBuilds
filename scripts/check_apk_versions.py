"""
Fetch the latest APK version of each monitored app and detect changes
since the previous run (last-tags.json).

Lookup order: Google Play (metadata only) -> the mirrors from
providers.download_priority(app)

Robustness design:
  * Once Google Play is known to be unusable, do not try it again
    during this run
    - PlayUnavailableError (dispenser cannot start, auth impossible,
      etc.): give up immediately
    - PlayLookupError (individual lookup failure): give up after N
      consecutive failures
    - Empty identity (package not listed, etc.): Google Play itself is
      healthy, so do not count it
    (A dispenser startup failure takes about a minute each time, and
    repeating it for every app would hit the job's timeout-minutes.)
  * The whole step has a deadline; anything past it is recorded as a
    "resolution failure" and the step heads for a normal exit
    (a forced timeout cancel would lose both GITHUB_OUTPUT and the
    health report)
  * Output and report are always written, via finally / on SIGTERM
  * An unexpected error for one app must not stop the checks for the
    other apps

Environment variables:
  VERSION_PINNED_APPS                    JSON array of apps to skip APK monitoring for
  APK_CHECK_DEADLINE_SECONDS             overall deadline (default 900)
  APK_PLAY_MAX_CONSECUTIVE_FAILURES      consecutive individual lookup failures
                                         before giving up on Google Play (default 3)
  (on the src/google_play_metadata.py side: GPLAYDL_MAX_INFRA_FAILURES,
    GPLAYDL_DISPENSER_START_TIMEOUT, GPLAYDL_LOOKUP_TIMEOUT)
"""
import json, os, sys, logging, pathlib, signal, time
sys.path.insert(0, str(pathlib.Path(__file__).parent.parent))
logging.basicConfig(level=logging.WARNING)
# Keep dispenser progress (clone/build/startup time, readiness) in the CI log
logging.getLogger("src.local_gplaydl_dispenser").setLevel(logging.INFO)

START = time.monotonic()

# When stdout is a pipe it is block-buffered, and a forced timeout kill
# loses the log (in fact, no PLAY:/FALLBACK: lines survived at all).
# Use line buffering so they are kept.
try:
    sys.stdout.reconfigure(line_buffering=True)
    sys.stderr.reconfigure(line_buffering=True)
except Exception:
    pass


def _env_int(name: str, default: int) -> int:
    try:
        value = int(os.environ.get(name, "") or default)
        return value if value > 0 else default
    except ValueError:
        return default


DEADLINE_SECONDS = _env_int("APK_CHECK_DEADLINE_SECONDS", 900)
PLAY_MAX_FAILURES = _env_int("APK_PLAY_MAX_CONSECUTIVE_FAILURES", 3)


def load_last_tags() -> dict:
    if not os.path.exists("last-tags.json"):
        return {}
    try:
        with open("last-tags.json", encoding="utf-8") as f:
            content = f.read().strip()
        data = json.loads(content)
        if not isinstance(data, dict):
            # Valid JSON, wrong shape (``[]``/``null``/``123``, or an
            # empty/truncated file): same corruption, same refusal
            # (PDCA P-32).
            raise SystemExit(
                "last-tags.json is corrupt (not a JSON object); "
                "refusing to treat recorded state as empty."
            )
        return data
    except (json.JSONDecodeError, ValueError) as e:
        # Fail closed (RC-E E-CORE-1): treating corruption as {} makes
        # every app look "updated" (a full-matrix rebuild), and a
        # later persist from that empty baseline permanently loses
        # the recorded state.  The writer (save_successful_state)
        # already refuses corrupt state; readers must agree.
        raise SystemExit(
            f"last-tags.json is corrupt ({e}); refusing to treat "
            "recorded state as empty."
        ) from e


def compare_recorded_version(prev_raw: object, cur) -> str:
    """Compare a recorded ``apk_<app>`` value against a new candidate.

    Returns one of ``"updated"``, ``"unchanged"``, ``"downgrade"``.

    Audit R7-B-06 / A7-02 (W2-11): detection must compare the (name,
    code) pair, not the name alone.  A code-only hotfix re-release
    (same name, higher code) is an update; a lower code is a
    downgrade — a mirror rollback or stale listing — and must never
    dispatch as UPDATED.  Legacy recorded values carry no code
    (bare name); with the same name they compare unchanged so the
    migration to code-bearing records does not trigger a one-time
    full-matrix rebuild — the persist writer re-anchors to the
    code-bearing form on the next successful build of the app.
    """
    from src.versioning import (
        VersionCandidate,
        canonical_version,
        classify_release_change,
        parse_candidate,
    )

    prev_text = str(prev_raw or "").strip()
    if not prev_text:
        return "updated"
    prev = parse_candidate(prev_text)
    if prev is None:
        return "updated"
    # Delegate to the shared contract (batch-7 handoff): this
    # function used to re-implement classify_release_change, so the
    # two could drift.  Canonicalize names first, as before, so
    # equivalent spellings still compare unchanged.
    return classify_release_change(
        VersionCandidate(
            name=canonical_version(prev.name),
            code=str(_code_as_int(prev.code))
            if _code_as_int(prev.code) is not None
            else None,
        ),
        VersionCandidate(
            name=canonical_version(cur.name),
            code=str(_code_as_int(cur.code))
            if _code_as_int(cur.code) is not None
            else None,
        ),
    )


def _code_as_int(code: object) -> int | None:
    """Parse a versionCode to int; None when absent or non-numeric."""
    if code is None:
        return None
    text = str(code).strip()
    return int(text) if text.isdigit() else None


def monitored_apps(patch_list, version_pinned, unsupported=()) -> list:
    """Apps to monitor for APK updates, in config order.

    Version-pinned apps are excluded (patch compatibility is
    authoritative), and so are apps whose every leg is declared
    skip_build / enabled=false: they are never built
    (prepare_matrix excludes them), so monitoring them can only
    produce a false resolution failure or a dispatch for an app
    the matrix then drops -- the same shape that failed the
    weekly provider-health job for gta-san-andreas and minecraft
    (issue #1779).  Their review_after date is enforced by
    scripts/provider_health.py, which still probes declared
    skips and fails when the review is overdue.  An app with at
    least one buildable leg stays monitored.
    """
    legs = {}
    for item in patch_list:
        legs.setdefault(item["app_name"], []).append(item)
    apps = []
    for name, items in legs.items():
        if name in version_pinned:
            continue
        if name in unsupported:
            logging.warning(
                "APK monitoring skipped (no patch supports it): %s", name
            )
            continue
        if all(
            item.get("skip_build") is True or item.get("enabled") is False
            for item in items
        ):
            logging.warning(
                "APK monitoring skipped (declared skip_build): %s", name
            )
            continue
        apps.append(name)
    return apps

def load_version_pinned() -> set:
    return _load_app_set("VERSION_PINNED_APPS")


def _load_app_set(env_name: str) -> set:
    raw = os.environ.get(env_name, "[]") or "[]"
    try:
        return set(json.loads(raw))
    except Exception:
        return set()


def filter_new_apps(new_apps, unsupported):
    """Drop unsupported-only apps from unpublished build targets."""
    kept = [app for app in new_apps if app not in unsupported]
    dropped = [app for app in new_apps if app in unsupported]
    return kept, dropped


def main() -> int:
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))

    last = load_last_tags()

    with open("my-patch-config.json", encoding="utf-8") as f:
        patch_list = json.load(f)["patch_list"]

    # Apps with an explicit patch-supported version are intentionally excluded from
    # latest-APK monitoring. Patch compatibility is authoritative: a newer Play APK
    # must never override an explicitly required patch version.
    # Newly added apps, or apps whose source changed, are caught by
    # neither APK monitoring nor existing-source update detection. Add
    # (app, source) pairs missing from the published catalog to the
    # automatic build targets.
    try:
        from scripts.find_unpublished_targets import unpublished_apps
        new_apps, new_notes = unpublished_apps()
    except Exception as error:  # this helper must not stop APK monitoring itself
        new_apps, new_notes = [], [f"unpublished-target check failed: {error}"]
    unsupported = _load_app_set("UNSUPPORTED_APPS")
    new_apps, dropped_new = filter_new_apps(new_apps, unsupported)
    for app in dropped_new:
        print(
            "NEW TARGET: skipped unsupported-only app "
            f"(no patch supports it): {app}"
        )
    for note in new_notes:
        print(f"NEW TARGET: {note}")

    version_pinned = load_version_pinned()
    if version_pinned:
        logging.warning("APK監視スキップ対象（推奨バージョン固定）: %s", sorted(version_pinned))
    else:
        # An empty value means "monitor all apps". A failure in
        # detect_version_pinned is often the cause, so make it stand out.
        print("::warning::VERSION_PINNED_APPS が空です。全アプリを APK 監視対象として処理します"
              "（Detect version-pinned apps の結果を確認してください）")

    apps = monitored_apps(patch_list, version_pinned, unsupported)

    from src import google_play_metadata, providers, utils
    from src.versioning import classify_release_change, parse_candidate

    any_apk_updated = False
    apk_updated_apps: list[str] = []
    resolution_failures: dict[str, list[str]] = {}
    unchecked: list[str] = []
    results: dict[str, bool] = {}          # app -> updated?
    downgrades: dict[str, str] = {}        # app -> "recorded -> resolved"
    state = {"play_failures": 0, "play_disabled": False, "play_reason": ""}
    PlayUnavailableError = google_play_metadata.PlayUnavailableError

    def disable_play(reason: str):
        if not state["play_disabled"]:
            state["play_disabled"] = True
            state["play_reason"] = reason
            print(f"::warning::Google Play をこの実行では以降スキップします: {reason}")

    def safe_log(error, limit=300):
        try:
            return utils.safe_text_for_log(error, limit)
        except Exception:
            return str(error)[:limit]

    def resolve(app: str):
        """Return (version | None, provider_errors); unexpected exceptions
        are stored in errors too."""
        cur = None
        errors: list[str] = []
        package = providers.configured_package(app)

        # Google Play is the freshest source for an unrestricted/current release.
        # This is metadata-only: no APK bytes are downloaded. If Play is unavailable
        # (credentials, region, device profile, or temporary outage), keep the
        # existing provider chain as a resilient fallback.
        if package and state["play_disabled"]:
            errors.append(f"google-play: skipped (disabled: {state['play_reason']})")
        elif package:
            try:
                identity = google_play_metadata.current_release_identity(
                    package, strict=True
                )
                state["play_failures"] = 0      # Google Play itself is responding
                if identity is not None:
                    # A7-02: keep the full identity (name AND code).
                    # The old code kept only the name here, so a
                    # versionName-preserving hotfix that only raised the
                    # versionCode was never detected as an update.
                    cur = identity
                    print(f"PLAY: {app}: current={identity.name} versionCode={identity.code}")
                else:
                    errors.append("google-play: returned no current identity")
            except PlayUnavailableError as error:
                errors.append(f"google-play: {type(error).__name__}: {safe_log(error)}")
                disable_play(safe_log(error, 200))
            except Exception as error:
                state["play_failures"] += 1
                errors.append(f"google-play: {type(error).__name__}: {safe_log(error)}")
                if state["play_failures"] >= PLAY_MAX_FAILURES:
                    disable_play(f"{state['play_failures']} consecutive lookup failures")

        if cur is None:
            if package:
                print(f"FALLBACK: {app}: Google Play failed; trying configured providers")
            for platform in providers.download_priority(app):
                if time.monotonic() - START > DEADLINE_SECONDS:
                    errors.append("deadline exceeded while trying mirrors")
                    break
                try:
                    config = providers.load_config(app, platform)
                    if config is None:
                        errors.append(f"{platform}: no configuration")
                        continue
                    ver = providers.MODULES[platform].get_latest_version(app, config)
                    if ver:
                        # Mirror versions are name strings, but a code
                        # may be embedded (e.g. "88600 (8.8.6)"); keep
                        # whatever parse_candidate recovers.
                        candidate = parse_candidate(ver)
                        if candidate is None:
                            errors.append(f"{platform}: unparseable version {ver!r}")
                            continue
                        cur = candidate
                        break
                    errors.append(f"{platform}: returned no version")
                except Exception as error:
                    errors.append(f"{platform}: {type(error).__name__}: {safe_log(error)}")
        return cur, errors

    try:
        for app in apps:
            if time.monotonic() - START > DEADLINE_SECONDS:
                unchecked.append(app)
                resolution_failures[app] = [f"deadline ({DEADLINE_SECONDS}s) exceeded; not checked"]
                continue

            try:
                cur, errors = resolve(app)
            except Exception as error:   # continue even on unexpected resolve errors
                cur, errors = None, [f"unexpected: {type(error).__name__}: {safe_log(error)}"]

            if cur is None:
                print(f"WARNING: {app}: could not resolve APK version, skipping")
                resolution_failures[app] = errors
                results[app] = False
                continue

            # A7-02 / B R7-B-06: compare the (name, code) pair, not
            # the name string alone.  A code-only hotfix is an update;
            # a rollback is never dispatched as one.
            prev_text = last.get(f"apk_{app}", "")
            prev = parse_candidate(prev_text) if prev_text else None
            decision = classify_release_change(prev, cur)
            if decision == "updated":
                print(f"UPDATED: {app} APK updated: {prev_text!r} -> {cur.describe()!r}")
                any_apk_updated = True
                apk_updated_apps.append(app)
                results[app] = True
            elif decision == "downgrade":
                # Not an update: a rollback must not dispatch a build
                # of an older base.  Warn loudly and leave the recorded
                # state untouched for a human to confirm.
                print(
                    f"::warning::DOWNGRADE: {app} resolved version "
                    f"{cur.describe()!r} is older than recorded "
                    f"{prev_text!r}; not dispatching a build"
                )
                downgrades[app] = f"{prev_text} -> {cur.describe()}"
                results[app] = False
            else:
                print(f"UNCHANGED: {app} APK unchanged: {cur.describe()}")
                results[app] = False
    finally:
        write_outputs(apps, results, unchecked, any_apk_updated, apk_updated_apps,
                      resolution_failures,
                      (state["play_reason"] or True) if state["play_disabled"] else False,
                      new_apps, downgrades)

    return 1 if resolution_failures else 0


def write_outputs(apps, results, unchecked, any_apk_updated, apk_updated_apps,
                  resolution_failures, play_disabled, new_apps=(), downgrades=None):
    github_output = os.environ.get("GITHUB_OUTPUT")
    # updated_apps feeds build.yml's matrix selection. Besides APK
    # updates it includes not-yet-published new targets
    # (apk_updated_apps stays purely APK updates).
    build_apps = list(dict.fromkeys([*apk_updated_apps, *new_apps]))
    lines = []
    for app in apps:
        lines.append(f"apkver_{app}={str(results.get(app, False)).lower()}")
    lines += [
        # The existing dispatch step starts on this value, so new
        # targets must also make it true
        f"any_apk_updated={str(any_apk_updated or bool(new_apps)).lower()}",
        f"apk_updated_apps={json.dumps(apk_updated_apps)}",
        # R7-B-06 alias: same downgrade set under B's output name.
        f"apk_downgraded_apps={json.dumps(sorted((downgrades or {}).keys()))}",
        f"updated_apps={','.join(build_apps)}",
        f"apk_version_health_ok={str(not resolution_failures).lower()}",
        f"apk_version_failed_apps={json.dumps(sorted(resolution_failures))}",
        f"apk_version_downgrades={json.dumps(sorted((downgrades or {}).keys()))}",
    ]
    if github_output:
        with open(github_output, "a", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
    else:
        print("\n".join(lines))

    from datetime import datetime, timedelta, timezone as _tz
    _jst = _tz(timedelta(hours=9), name="JST")
    _generated = datetime.now(_jst).strftime("%Y-%m-%d %H:%M JST")
    report = ["## APK version discovery", "", f"Generated: {_generated}", ""]
    if new_apps:
        report += [
            "> 🆕 未公開の新規ターゲットを自動ビルド対象に追加しました: "
            + ", ".join(new_apps),
            "",
        ]
    if play_disabled:
        report += [
            "> ⚠️ Google Play が利用不可と判断されたため、以降はミラーのみで確認しました。"
            + (f" 理由: `{play_disabled}`" if isinstance(play_disabled, str) else ""),
            "",
        ]
    if unchecked:
        report += [f"> ⚠️ 締め切り超過で未確認: {len(unchecked)} 件（{', '.join(unchecked)}）", ""]
    if downgrades:
        # A rollback is not dispatched as an update; a human must
        # confirm whether the recorded anchor should move backwards.
        report += [
            "> ⚠️ 巻き戻しを検出（更新として扱わず、ビルドは起動しません）:",
            "",
        ]
        for app, transition in sorted(downgrades.items()):
            report.append(f"- **{app}**: `{transition}`")
        report.append("")
    if resolution_failures:
        report.append(
            "The following apps had no working Google Play or mirror version source. "
            "Existing saved versions were preserved:"
        )
        report.append("")
        for app, errors in resolution_failures.items():
            report.append(f"- **{app}**")
            for error in errors:
                report.append(f"  - `{error.replace('`', '')}`")
    else:
        report.append(f"All {len(apps)} monitored apps resolved successfully.")
    with open("apk-version-health.md", "w", encoding="utf-8") as handle:
        handle.write("\n".join(report) + "\n")


if __name__ == "__main__":
    sys.exit(main())
