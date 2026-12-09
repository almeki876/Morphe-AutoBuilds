"""Local debug harness for the APK download route (no CI minutes burned).

Runs ONLY the metadata + identity-resolution phases of the production
download path for one or more apps and reports, per provider, whether a
patch-compatible candidate could be obtained, why not, and how long each
step took. It never downloads APK bytes, patches, signs, or scans.

Production code reused verbatim (no re-implementation of the logic):

- ``providers.configured_package``       -- package ID for the app
- ``download_apks._find_tools`` +
  ``utils.get_supported_version_candidates`` -- patch-bundle candidates
  (only with ``--source``, exactly like ``download_apks._download``)
- ``providers.resolve_patch_candidates`` -- live identity resolution
  across the seven resolver modules
- ``providers.download_priority``        -- the provider chain order
- ``providers.load_config``,
  ``versioning.pinned_candidate``,
  ``versioning.configured_fallback_candidates`` -- per-provider candidate
  selection, mirroring ``downloader.download_platform``
- each provider module's
  ``get_download_link_for_candidate`` / ``get_download_link`` -- link
  resolution, which is where the metadata phase ends in production too

The run stops right before ``downloader.download_resource`` (the first
byte fetch). The local APK cache is deliberately NOT consulted: restoring
it writes files, and the point of this harness is a side-effect-free probe
of the external routes. A provider that reports ``ok`` here can still fail
later on byte fetch / identity validation of the downloaded file; this
tool answers "can the route find the right release, and how fast".

Usage:
    python scripts/debug_download.py <app> [<app> ...] [--source <source>]
                                   [--limit N] [--json]

Exit status is 0 when every app has an obtainable candidate, 1 otherwise.
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src import providers, utils
from src.downloads import normalize_download
from src.versioning import (
    VersionCandidate,
    configured_fallback_candidates,
    pinned_candidate,
)
from scripts import download_apks


@dataclass
class StepResult:
    """One timed step: a phase or a single provider in the chain."""

    name: str
    status: str  # ok / failed / skipped / no-config / no-link
    seconds: float
    detail: str = ""
    candidate: VersionCandidate | None = None


@dataclass
class AppResult:
    app: str
    package: str | None = None
    steps: list[StepResult] = field(default_factory=list)
    candidates: list[VersionCandidate] = field(default_factory=list)
    chosen: StepResult | None = None

    @property
    def obtainable(self) -> bool:
        return self.chosen is not None


def _resolve_link(
    platform: str,
    platform_module,
    candidate: VersionCandidate,
    app_name: str,
    config: dict,
) -> str:
    """Resolve a download link for one candidate; mirrors download_platform.

    Returns the raw link value (URL string or DownloadSpec). Raises the
    same exceptions the production code would surface per candidate.
    """
    candidate_resolver = getattr(
        platform_module, "get_download_link_for_candidate", None
    )
    if candidate_resolver:
        link = candidate_resolver(candidate, app_name, config)
        if not link:
            raise ValueError("provider returned no download link")
        return link

    link = None
    alias_errors: list[str] = []
    for alias in candidate.aliases(platform):
        try:
            link = platform_module.get_download_link(alias, app_name, config)
            if link:
                break
        except Exception as alias_error:  # production aggregates these too
            alias_errors.append(
                f"{alias}: {type(alias_error).__name__}: {alias_error}"
            )
    if not link:
        if alias_errors:
            raise ValueError("; ".join(alias_errors))
        raise ValueError("provider returned no download link")
    return link


def _platform_candidates(
    platform: str,
    config: dict,
    version_candidates: list[VersionCandidate] | None,
) -> list[VersionCandidate]:
    """Candidate selection per provider; mirrors download_platform."""
    pinned = pinned_candidate(config)
    if platform == "github":
        candidates = list(version_candidates) if version_candidates else []
        if not candidates:
            candidates = [pinned] if pinned else []
        if not candidates:
            platform_module = providers.MODULES["github"]
            latest = platform_module.get_latest_version(
                config.get("_app_name", ""), config
            )
            candidates = [VersionCandidate(name=str(latest))] if latest else []
    elif version_candidates is not None:
        candidates = list(version_candidates)
        if not candidates and pinned:
            candidates = [pinned]
    else:
        candidates = [pinned] if pinned else []
    candidates.extend(configured_fallback_candidates(config))
    return candidates


def _probe_provider(
    app_name: str,
    platform: str,
    version_candidates: list[VersionCandidate] | None,
    *,
    candidate_limit: int,
    clock,
) -> StepResult:
    started = clock()
    try:
        config = providers.load_config(app_name, platform)
    except Exception as error:
        return StepResult(
            platform, "failed", clock() - started,
            f"config error: {type(error).__name__}: {error}",
        )
    if config is None:
        return StepResult(platform, "no-config", clock() - started, "no config")

    config = dict(config)
    config["_app_name"] = app_name

    direct_url = config.get("direct_url")
    if direct_url:
        chosen = None
        if version_candidates:
            chosen = version_candidates[0]
        else:
            pinned = pinned_candidate(config)
            if pinned:
                chosen = pinned
            elif config.get("version"):
                chosen = VersionCandidate(name=str(config["version"]))
        host = urlparse(str(direct_url)).netloc or str(direct_url)
        return StepResult(
            platform, "ok", clock() - started,
            f"direct_url ({host}); bytes not fetched",
            candidate=chosen,
        )

    try:
        candidates = _platform_candidates(platform, config, version_candidates)
    except Exception as error:
        return StepResult(
            platform, "failed", clock() - started,
            f"candidate selection failed: {type(error).__name__}: {error}",
        )
    if not candidates:
        # Production falls back to the provider's latest version.
        platform_module = providers.MODULES[platform]
        try:
            latest = platform_module.get_latest_version(app_name, config)
        except Exception as error:
            return StepResult(
                platform, "failed", clock() - started,
                f"get_latest_version failed: {type(error).__name__}: {error}",
            )
        if not latest:
            return StepResult(
                platform, "no-link", clock() - started,
                "no candidates and no latest version",
            )
        candidates = [VersionCandidate(name=str(latest))]

    platform_module = providers.MODULES[platform]
    errors: list[str] = []
    attempted: set[tuple[str, str | None]] = set()
    for candidate in candidates[:candidate_limit]:
        key = (candidate.name, candidate.code)
        if key in attempted:
            continue
        attempted.add(key)
        try:
            link = _resolve_link(
                platform, platform_module, candidate, app_name, config
            )
        except Exception as error:
            errors.append(
                f"{candidate.canonical}: {type(error).__name__}: {error}"
            )
            if isinstance(error, utils.BotProtectionError):
                errors.append("bot protection; provider aborted")
                break
            continue
        spec = normalize_download(link)
        host = urlparse(spec.url).netloc or spec.url
        return StepResult(
            platform, "ok", clock() - started,
            f"link resolved at {host}; bytes not fetched",
            candidate=candidate,
        )
    detail = "; ".join(errors[-3:]) if errors else "no link for any candidate"
    return StepResult(platform, "no-link", clock() - started, detail)


def probe_app(
    app_name: str,
    *,
    source: str | None = None,
    candidate_limit: int | None = None,
    clock=time.perf_counter,
) -> AppResult:
    """Run the metadata/identity phases for one app, production-style."""
    import os

    if candidate_limit is None:
        candidate_limit = max(1, int(os.getenv("APK_VERSION_CANDIDATES", "5")))
    result = AppResult(app=app_name)

    package = providers.configured_package(app_name)
    result.package = package
    if not package:
        result.steps.append(
            StepResult("package", "failed", 0.0, "no package ID configured")
        )
        return result

    version_candidates: list[VersionCandidate] | None = None
    if source:
        started = clock()
        try:
            _, cli, bundle = download_apks._find_tools(source)
            # Bundle/CLI inspection extracts files (e.g. patches-list.json)
            # into the working directory. Run it in a scratch directory so
            # this read-only probe never rewrites repository files.
            import tempfile

            cli_path = Path(cli).resolve()
            bundle_path = Path(bundle).resolve()
            original_cwd = Path.cwd()
            with tempfile.TemporaryDirectory(prefix="debug-download-") as tmp:
                os.chdir(tmp)
                try:
                    patch_candidates = utils.get_supported_version_candidates(
                        package, str(cli_path), str(bundle_path)
                    )
                finally:
                    os.chdir(original_cwd)
            version_candidates = providers.resolve_patch_candidates(
                app_name, package, patch_candidates
            )
            result.candidates = list(version_candidates)
            result.steps.append(
                StepResult(
                    "patch-candidates+identity", "ok", clock() - started,
                    ", ".join(c.describe() for c in version_candidates)
                    or "bundle declares no candidates",
                )
            )
        except Exception as error:
            result.steps.append(
                StepResult(
                    "patch-candidates+identity", "failed", clock() - started,
                    f"{type(error).__name__}: {error} "
                    "(continuing with configured pins only)",
                )
            )
            version_candidates = None
    else:
        started = clock()
        pins: list[VersionCandidate] = []
        for platform in providers.download_priority(app_name):
            config = providers.load_config(app_name, platform)
            if config:
                pinned = pinned_candidate(config)
                if pinned and pinned not in pins:
                    pins.append(pinned)
        if pins:
            resolved = providers.resolve_patch_candidates(
                app_name, package, pins
            )
            result.candidates = list(resolved)
            version_candidates = resolved
        result.steps.append(
            StepResult(
                "identity (pins only)", "ok", clock() - started,
                ", ".join(c.describe() for c in result.candidates)
                or "no pins; use --source for bundle candidates",
            )
        )

    for platform in providers.download_priority(app_name):
        step = _probe_provider(
            app_name,
            platform,
            version_candidates,
            candidate_limit=candidate_limit,
            clock=clock,
        )
        result.steps.append(step)
        if step.status == "ok":
            result.chosen = step
            break
    return result


def format_report(results: list[AppResult]) -> str:
    lines: list[str] = []
    for result in results:
        lines.append(f"== {result.app} ({result.package or 'no package'}) ==")
        if result.candidates:
            lines.append(
                "candidates: "
                + ", ".join(c.describe() for c in result.candidates)
            )
        lines.append(f"{'step':<28} {'result':<10} {'time':>8}  detail")
        for step in result.steps:
            lines.append(
                f"{step.name:<28} {step.status:<10} "
                f"{step.seconds:>7.2f}s  {step.detail}"
            )
        if result.chosen is not None:
            candidate = result.chosen.candidate
            label = candidate.describe() if candidate else "(unversioned)"
            lines.append(
                f"=> obtainable: {result.chosen.name} {label}"
            )
        else:
            lines.append("=> NOT obtainable via any provider")
        lines.append("")
    return "\n".join(lines)


def _to_json(results: list[AppResult]) -> dict:
    return {
        result.app: {
            "package": result.package,
            "candidates": [
                {"name": c.name, "code": c.code} for c in result.candidates
            ],
            "steps": [
                {
                    "step": s.name,
                    "status": s.status,
                    "seconds": round(s.seconds, 3),
                    "detail": s.detail,
                    "candidate": (
                        {"name": s.candidate.name, "code": s.candidate.code}
                        if s.candidate
                        else None
                    ),
                }
                for s in result.steps
            ],
            "obtainable": (
                {
                    "provider": result.chosen.name,
                    "candidate": (
                        {
                            "name": result.chosen.candidate.name,
                            "code": result.chosen.candidate.code,
                        }
                        if result.chosen.candidate
                        else None
                    ),
                }
                if result.chosen
                else None
            ),
        }
        for result in results
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Probe the download route (metadata + identity only)."
    )
    parser.add_argument("apps", nargs="+", help="app names, e.g. netflix-ninja")
    parser.add_argument(
        "--source",
        default=None,
        help="patch source (e.g. morphe) to resolve bundle candidates "
        "exactly like production; without it only configured pins are used",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=None,
        help="max candidates tried per provider "
        "(default: APK_VERSION_CANDIDATES or 5)",
    )
    parser.add_argument("--json", action="store_true", help="JSON output")
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.WARNING, format="%(message)s")

    results = [
        probe_app(app, source=args.source, candidate_limit=args.limit)
        for app in args.apps
    ]
    if args.json:
        print(json.dumps(_to_json(results), indent=2, ensure_ascii=False))
    else:
        print(format_report(results))
    return 0 if all(r.obtainable for r in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
