"""Exercise live APK version discovery and produce durable health reports."""

from __future__ import annotations

import argparse
from datetime import date, datetime, timezone
import json
import logging
import os
from pathlib import Path
import sys
import time

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src import providers, utils
from src.versioning import canonical_version


def _config() -> dict:
    return json.loads(
        (ROOT / "my-patch-config.json").read_text(encoding="utf-8")
    )


def _apps(config: dict | None = None) -> list[str]:
    config = _config() if config is None else config
    return list(
        dict.fromkeys(item["app_name"] for item in config["patch_list"])
    )


def declared_skips(config: dict | None = None) -> dict[str, dict]:
    """Apps whose every leg is declared skip_build / enabled=false.

    Such an app is not built (prepare_matrix excludes it), so no
    provider resolving a version for it is the declared state, not a
    provider outage: gta-san-andreas and minecraft are paid apps
    with no legitimate free APK route, and counting them FAILED
    failed the weekly health job forever (issue #1779).  The skip
    is only honoured while its declaration is complete and current:
    a missing skip_reason / review_after, or a review_after date in
    the past, is reported as a failure by run() so a stale skip
    cannot silently hide an app.  An app with at least one buildable
    leg is never a declared skip.
    """
    config = _config() if config is None else config
    legs: dict[str, list[dict]] = {}
    for item in config["patch_list"]:
        legs.setdefault(item["app_name"], []).append(item)
    skips: dict[str, dict] = {}
    for app, items in legs.items():
        if all(
            item.get("skip_build") is True or item.get("enabled") is False
            for item in items
        ):
            skips[app] = {
                "skip_reason": next(
                    (
                        item.get("skip_reason")
                        for item in items
                        if item.get("skip_reason")
                    ),
                    None,
                ),
                "review_after": next(
                    (
                        item.get("review_after")
                        for item in items
                        if item.get("review_after")
                    ),
                    None,
                ),
            }
    return skips


def _skip_problem(skip: dict, today: date) -> str | None:
    """Why a declared skip must fail the health check, or None."""
    if not isinstance(skip.get("skip_reason"), str) or not skip[
        "skip_reason"
    ].strip():
        return "declared skip without skip_reason"
    raw = skip.get("review_after")
    try:
        review_after = date.fromisoformat(raw)
    except (TypeError, ValueError):
        return "declared skip without a valid review_after date"
    if today > review_after:
        return f"declared skip review overdue since {review_after.isoformat()}"
    return None


def _safe_error(error: Exception) -> str:
    return f"{type(error).__name__}: {utils.safe_text_for_log(error)}"


def _markdown(report: dict) -> str:
    lines = [
        "# APK provider health",
        "",
        f"Checked: `{report['checked_at']}`",
        "",
        f"Healthy apps: **{report['healthy_apps']}/{report['total_apps']}**"
        f" buildable, declared skipped: **{report['skipped_apps']}**",
        "",
        "| App | Result | Working providers | Details |",
        "|---|---:|---|---|",
    ]
    for app in report["apps"]:
        working = ", ".join(
            f"{item['provider']} ({item['version']})"
            for item in app["providers"]
            if item["status"] == "ok"
        ) or "—"
        details = "; ".join(
            f"{item['provider']}: {item.get('error', item['status'])}"
            for item in app["providers"]
            if item["status"] != "ok"
        )
        if app.get("declared_skip"):
            skip = app["declared_skip"]
            note = (
                f"declared skip (review after {skip.get('review_after')}): "
                f"{skip.get('skip_reason')}"
            )
            if app.get("skip_problem"):
                note = f"{app['skip_problem']}; {note}"
            details = f"{note}; {details}" if details else note
        details = details.replace("|", "\\|")[:1500] or "—"
        if app.get("declared_skip") and not app.get("skip_problem"):
            status = "SKIPPED"
        else:
            status = "OK" if app["healthy"] else "FAILED"
        lines.append(f"| {app['app']} | {status} | {working} | {details} |")
    lines.extend(
        [
            "",
            "A failure means no configured provider could resolve a current "
            "version for a buildable app, or a declared skip is incomplete "
            "or past its review_after date. A single provider failure is "
            "informational when another provider works. SKIPPED apps are "
            "still probed, so a provider route appearing for one is "
            "visible in the Working providers column.",
        ]
    )
    return "\n".join(lines) + "\n"


def run(
    selected_apps: list[str],
    target_successes: int,
    max_providers: int,
    delay: float,
    skips: dict[str, dict] | None = None,
    today: date | None = None,
) -> dict:
    skips = declared_skips() if skips is None else skips
    today = datetime.now(timezone.utc).date() if today is None else today
    app_results: list[dict] = []
    for app in selected_apps:
        attempts: list[dict] = []
        successes = 0
        priority = providers.download_priority(app)[:max_providers]
        for provider in priority:
            attempt = {"provider": provider, "status": "failed"}
            try:
                config = providers.load_config(app, provider)
                if config is None:
                    attempt.update(status="skipped", error="no configuration")
                else:
                    version = providers.MODULES[provider].get_latest_version(
                        app, config
                    )
                    if not version:
                        raise ValueError("provider returned no version")
                    attempt.update(status="ok", version=canonical_version(version))
                    successes += 1
            except Exception as error:
                attempt["error"] = _safe_error(error)
            attempts.append(attempt)
            if successes >= target_successes:
                break
            if delay:
                time.sleep(delay)
        skip = skips.get(app)
        problem = _skip_problem(skip, today) if skip is not None else None
        result = {
            "app": app,
            # A current declared skip is healthy-as-declared even when
            # no provider resolves (that is why it is skipped); an
            # incomplete or overdue skip fails closed.
            "healthy": problem is None and (successes > 0 or skip is not None),
            "providers": attempts,
        }
        if skip is not None:
            result["declared_skip"] = skip
            if problem is not None:
                result["skip_problem"] = problem
        app_results.append(result)
        label = (
            "SKIPPED"
            if skip is not None and problem is None
            else "OK"
            if result["healthy"]
            else "FAILED"
        )
        print(
            f"{label}: {app} ({successes} provider(s))",
            flush=True,
        )

    buildable = [item for item in app_results if "declared_skip" not in item]
    healthy = sum(item["healthy"] for item in buildable)
    skipped = sum(
        1
        for item in app_results
        if "declared_skip" in item and not item.get("skip_problem")
    )
    return {
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "healthy": all(item["healthy"] for item in app_results),
        "healthy_apps": healthy,
        "total_apps": len(buildable),
        "skipped_apps": skipped,
        "apps": app_results,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--apps", help="comma-separated app names")
    parser.add_argument("--target-successes", type=int, default=2)
    parser.add_argument("--max-providers", type=int, default=6)
    parser.add_argument("--delay", type=float, default=0.5)
    parser.add_argument("--json-output", type=Path, default=Path("provider-health.json"))
    parser.add_argument(
        "--markdown-output", type=Path, default=Path("provider-health.md")
    )
    args = parser.parse_args()
    logging.getLogger().setLevel(logging.WARNING)
    selected = (
        [item.strip() for item in args.apps.split(",") if item.strip()]
        if args.apps
        else _apps()
    )
    report = run(
        selected,
        max(1, args.target_successes),
        max(1, args.max_providers),
        max(0.0, args.delay),
    )
    args.json_output.write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    args.markdown_output.write_text(_markdown(report), encoding="utf-8")

    output = os.getenv("GITHUB_OUTPUT")
    if output:
        with open(output, "a", encoding="utf-8") as handle:
            handle.write(f"healthy={str(report['healthy']).lower()}\n")
            handle.write(
                "failed_apps="
                + json.dumps(
                    [item["app"] for item in report["apps"] if not item["healthy"]]
                )
                + "\n"
            )
            handle.write(
                "skipped_apps="
                + json.dumps(
                    [
                        item["app"]
                        for item in report["apps"]
                        if "declared_skip" in item
                        and not item.get("skip_problem")
                    ]
                )
                + "\n"
            )
    return 0 if report["healthy"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
