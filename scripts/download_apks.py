"""Download matrix APK inputs before the CPU-heavy patch jobs."""

from __future__ import annotations

import hashlib
import inspect
import json
import logging
import os
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src import apk_cache, apk_identity, apk_validation, aurora_play, browser_fallback, downloader, google_play_metadata, play_version_resolver, provider_breaker, providers, run_budget, utils, versioning
from src.atomic_write import write_text_atomic
from src.versioning import VersionCandidate, pinned_candidate


def _find_tools(source: str) -> tuple[list[Path], Path, Path]:
    files, source_name = downloader.download_required(source)
    is_morphe = any("morphe" in f.name.lower() and f.suffix == ".jar" for f in files)
    is_morphe = is_morphe or any(f.suffix == ".mpp" for f in files)
    is_morphe = is_morphe or "morphe" in source.lower() or "custom" in source.lower()
    reseam_bundle = utils.find_latest_patch_bundle(files, (".reseam",))
    if reseam_bundle is not None:
        cli = utils.find_file(files, prefix="reseam-")
        bundle = reseam_bundle
    else:
        cli = (
            utils.find_morphe_cli(files)
            if is_morphe
            else utils.find_file(files, contains="revanced-cli", suffix=".jar")
        )
        bundle = (
            utils.find_latest_patch_bundle(files, (".mpp",))
            if is_morphe
            else utils.find_latest_patch_bundle(files, (".rvp", ".mpp"))
            or utils.find_file(files, contains="patches", suffix=".jar")
        )
    if not cli or not bundle:
        raise RuntimeError(f"Could not locate CLI/bundle for {source}: {files}")
    return files, cli, bundle


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _expected_candidate(
    app_name: str,
    platform: str,
    version: str,
    candidates: list[VersionCandidate],
) -> VersionCandidate | None:
    candidate = next(
        (candidate for candidate in candidates if candidate.canonical == version),
        None,
    )
    if candidate is not None:
        if candidate.code:
            # Audit B-01/A-C1: never hand a gate a candidate still carrying
            # the patch CLI ``raw`` form. Reconstruct it as an exact
            # (name, code) identity so validation always compares the
            # versionCode as well as the versionName.
            return VersionCandidate(name=candidate.name, code=candidate.code)
        # An exact versionCode makes validation compare the code as well
        # as the name: sibling builds that share a versionName (e.g.
        # phone vs TV) must not pass on the name alone. The code is
        # resolved from live provider metadata at runtime, never from a
        # hardcoded config pin.
        package = providers.configured_package(app_name)
        discovered_code = (
            versioning.discovered_version_code(package, version) if package else None
        )
        if not discovered_code and package:
            try:
                discovered_code = play_version_resolver.resolve_version_code(
                    package,
                    version,
                    context=f"identity validation of {app_name} via {platform}",
                )
            except play_version_resolver.VersionCodeResolutionError as error:
                logging.warning(
                    "Could not dynamically resolve a versionCode for %s %s; "
                    "the explicit-version identity gate will stop this "
                    "leg rather than validate on the versionName alone: %s",
                    app_name,
                    version,
                    error,
                )
        if discovered_code:
            # The code was confirmed by live provider metadata during this
            # run, so it is an exact manifest identity: drop the patch CLI
            # ``raw`` relaxation and let validation compare versionCode.
            return VersionCandidate(name=candidate.name, code=discovered_code)
        return candidate

    config = providers.load_config(app_name, platform) or {}
    pinned = pinned_candidate(config)
    if pinned and pinned.canonical == version:
        return pinned

    if candidates:
        # The patch bundle declares compatible versions, and this download
        # matches none of them (nor the configured pin). Per
        # providers.resolve_patch_candidates, a provider result that does
        # not match a patch candidate is discarded rather than substituted,
        # so do not fabricate an expected identity from the downloaded
        # version itself; the caller rejects this provider result.
        return None

    package = providers.configured_package(app_name)
    discovered_code = versioning.discovered_version_code(package, version) if package else None
    return VersionCandidate(name=version, code=discovered_code)


def _pinned_version_matches(app_name: str, platform: str, version: str) -> bool:
    """Whether a configured version pin selected ``version`` (explicit leg)."""
    config = providers.load_config(app_name, platform) or {}
    pinned = pinned_candidate(config)
    return bool(pinned and pinned.canonical == version)


def _preferred_play_candidate(
    app_name: str,
    package: str,
    candidates: list[VersionCandidate],
) -> VersionCandidate | None:
    del app_name, package
    return candidates[0] if candidates else None


#: Provider result codes that blame our infrastructure, not the
#: provider's ability to serve the app (PDCA P-04).  Recorded under
#: provider_breaker.INFRASTRUCTURE_CAUSES so they never demote.
_INFRA_RESULT_CODES = {
    "DOWNLOAD_TIMEOUT": "timeout",
    "PROVIDER_BOT_PROTECTION": "bot_protection",
}


def _failure_cause_for_code(code: str | None) -> str | None:
    return _INFRA_RESULT_CODES.get(code or "")


def _play_failure_cause(error: BaseException) -> str | None:
    """Classify a Google Play failure for demotion accounting.

    Dispenser/auth, timeout, network and region failures are our
    infrastructure, not evidence that Play cannot serve this app;
    they must not demote Play (PDCA P-04).  Anything else is a
    provider-attributable failure (cause None).
    """
    if isinstance(
        error,
        (
            aurora_play.GooglePlayTimeout,
            aurora_play.GooglePlayDisabled,
            aurora_play.DispenserAccountNotRegisteredError,
            TimeoutError,
            ConnectionError,
        ),
    ):
        return "infrastructure"
    name = type(error).__name__.lower()
    text = str(error).lower()
    markers = (
        "dispenser",
        "unauthorized",
        "authentication",
        "region",
        "country",
        "exit node",
        "tailscale",
        "timed out",
        "timeout",
        "connection",
        "network",
    )
    if any(marker in name or marker in text for marker in markers):
        return "infrastructure"
    return None


#: Mirror providers whose exclusion also bars the opaque last-resort
#: tools (justapk/apkeep): their internal origin is not visible, so
#: an excluded mirror's bytes cannot be ruled out (PDCA P-85).
_OPAQUE_FALLBACK_BARRED_BY = frozenset(
    {
        "apkmirror",
        "apkpure",
        "uptodown",
        "aptoide",
        "apkcombo",
        "softonic",
        "androidapksfree",
    }
)


def _final_fallback_routes(app_name: str) -> tuple[str, ...]:
    """Last-resort routes still allowed by ``excluded_providers``.

    An exclusion means "do not use this provider for this app", and
    it applies to the final fallbacks too: fdroid-archive is barred
    by a ``fdroid`` exclusion, and the opaque justapk/apkeep tools
    are barred whenever any mirror provider is excluded, because
    which mirror served their bytes cannot be verified.
    """
    excluded = set(providers.excluded_providers(app_name))
    routes: list[str] = []
    if not excluded & _OPAQUE_FALLBACK_BARRED_BY:
        routes.extend(["justapk", "apkeep"])
    if "fdroid" not in excluded:
        routes.append("fdroid-archive")
    return tuple(routes)


def _resolve_fallback_version(
    app_name: str,
    package: str,
    candidates: list[VersionCandidate],
) -> str | None:
    """Version for the last-resort fallbacks (PDCA P-87).

    With patch candidates this is the first candidate, as before.
    Unrestricted (no candidates) used to dead-end here even though
    Play/provider routes had just tried the current release.  Now:
    a configured version pin (the documented gboard APKMirror
    variant pin) wins so every route aims at the same version --
    previously APKMirror alone grabbed the pinned old version while
    other routes grabbed latest -- then Play's current release
    identity, then the first attemptable provider's latest version.
    """
    if candidates:
        return candidates[0].canonical
    for provider in providers.download_priority(app_name):
        config = providers.load_config(app_name, provider) or {}
        pinned = pinned_candidate(config)
        if pinned:
            return pinned.canonical
    current = google_play_metadata.current_release_identity(package)
    if current is not None and current.canonical:
        return current.canonical
    for provider in providers.download_priority(app_name):
        module = providers.MODULES.get(provider)
        get_latest = getattr(module, "get_latest_version", None)
        if not callable(get_latest):
            continue
        config = providers.load_config(app_name, provider)
        if config is None:
            continue
        try:
            latest = get_latest(app_name, config)
        except Exception as error:
            logging.info(
                "fallback version lookup via %s failed for %s: %s",
                provider,
                app_name,
                error,
            )
            continue
        if latest:
            return str(latest)
    return None


def _new_cache_entries(before: set[Path]) -> set[Path]:
    if not apk_cache.CACHE_DIR.is_dir():
        return set()
    return {path for path in apk_cache.CACHE_DIR.iterdir() if path.is_file() and path not in before}


def _cache_snapshot() -> set[Path]:
    if not apk_cache.CACHE_DIR.is_dir():
        return set()
    return {path for path in apk_cache.CACHE_DIR.iterdir() if path.is_file()}


def _egress_policy(app_name: str) -> str:
    """Return the provider-neutral network routing policy for an app."""
    metadata = providers.load_app_metadata(app_name)
    value = str(metadata.get("egress_policy", "auto")).strip().lower()
    if value not in {"auto", "japan-first"}:
        logging.warning(
            "Unknown egress_policy=%r for %s; falling back to auto",
            value,
            app_name,
        )
        return "auto"
    return value


def _tailscale_fallback_active() -> bool:
    executable = shutil.which("tailscale")
    if not executable:
        return False
    try:
        result = subprocess.run(
            [executable, "status", "--json"],
            check=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        # Silent False here disables the Japan/Tailscale retry leg
        # with no trace of why (cf. the 2026-12-10 incident, where
        # the Japan route never ran and nothing said why).
        print(f"download: tailscale status probe failed: {error}", file=sys.stderr)
        return False
    return result.returncode == 0


def _japan_handoff_enabled(app_name: str) -> bool:
    """Only the Actions matrix job has the workflow stage that can connect Tailscale."""
    return (
        os.getenv("GITHUB_ACTIONS", "").lower() == "true"
        and os.getenv("APP_NAME", "") == app_name
    )


def _request_japan_first_handoff(app_name: str) -> None:
    """Skip known-useless non-JP network work for apps that require Japanese egress."""
    if _egress_policy(app_name) != "japan-first":
        return
    if not _japan_handoff_enabled(app_name):
        # Outside the Actions matrix job (i.e. the final provider rescue,
        # which unsets GITHUB_ACTIONS) the workflow Tailscale stage does not
        # exist, so this app is fetched over the DEFAULT route despite its
        # japan-first policy. Record that explicitly instead of letting the
        # rescue success masquerade as a Japan-egress success.
        logging.warning(
            "⚠️ %s: japan-first app fetched via the default route "
            "(provider rescue bypasses the Japan handoff by design)",
            app_name,
        )
    if not _japan_handoff_enabled(app_name) or _tailscale_fallback_active():
        return
    handoff = RuntimeError(
        f"{app_name} is configured for japan-first egress; requesting the workflow "
        "Tailscale retry before Google Play/provider network access"
    )
    # The hybrid latest-first wrapper must not treat this as a
    # latest-version failure: no provider round has run yet, so
    # falling back to an older cached version here would publish
    # the old version and suppress the workflow Japan stage that
    # exists to fetch the latest one.
    handoff.japan_handoff = True  # type: ignore[attr-defined]
    raise handoff


def _final_tailscale_provider_retry_enabled(app_name: str) -> bool:
    """Use the existing tailnet only in the final provider-rescue child process."""
    return (
        bool(os.getenv("GITHUB_RUN_ID", "").strip())
        and not os.getenv("GITHUB_ACTIONS", "").strip()
        and os.getenv("APP_NAME", "") == app_name
        and os.getenv("MORPHE_TAILSCALE_PROVIDER_RETRY", "") != "1"
        and _tailscale_fallback_active()
    )


def _enable_unique_japan_exit_node() -> None:
    """Re-enable the configured Tailscale exit node and verify JP egress.

    The workflow's provider-rescue step passes the repository variable
    TS_EXIT_NODE through the environment. It must be forwarded to the
    resolver: with an empty request the resolver can only auto-select
    when exactly one peer advertises exit-node capability, so the final
    retry died with "no exit node was configured" whenever zero or
    multiple peers advertised (and the configured node was never used).
    """
    from scripts.resolve_tailscale_exit_node import resolve_exit_node_ip

    executable = shutil.which("tailscale")
    if not executable:
        raise RuntimeError("tailscale CLI is unavailable for final provider retry")
    status_result = subprocess.run(
        [executable, "status", "--json"],
        check=True,
        capture_output=True,
        text=True,
        timeout=10,
    )
    status = json.loads(status_result.stdout)
    exit_node_ip = resolve_exit_node_ip(status, os.getenv("TS_EXIT_NODE", ""))
    # Without LAN access the exit node blackholes traffic to localhost
    # services (notably the local gplaydl dispenser's Postgres on
    # 127.0.0.1:5466), so the Play rescue dies with an infrastructure
    # error instead of a download failure. Same flag as
    # scripts/enable_tailscale_exit_node.py.
    subprocess.run(
        [
            "sudo",
            executable,
            "set",
            f"--exit-node={exit_node_ip}",
            "--exit-node-allow-lan-access=true",
        ],
        check=True,
        timeout=15,
    )
    # --until-direct=false: DERP-relayed pongs prove reachability;
    # the default exits non-zero without a direct path (2026-12-25
    # galaxy-a21-1 false unreachable). Egress verification below
    # remains the deciding check.
    subprocess.run(
        [executable, "ping", "-c", "1", "--until-direct=false", exit_node_ip],
        check=True,
        timeout=15,
    )
    verify = subprocess.run(
        [sys.executable, "scripts/verify_japan_egress.py"],
        check=False,
        timeout=60,
    )
    if verify.returncode != 0:
        raise RuntimeError("final Tailscale provider retry did not verify Japanese egress")


def _signer_observation_kwargs(app_name, provider):
    """PDCA P-05 wiring: pass app/provider to the signer-observation
    registry check in validate_identity (batch 9). Filtered by the
    callee signature so this tree also runs before that registry
    change is integrated; once integrated both kwargs flow through.
    """
    try:
        params = inspect.signature(apk_identity.validate_identity).parameters
    except (TypeError, ValueError):
        return {}
    kwargs = {"signer_app_name": app_name, "signer_provider": provider}
    return {key: value for key, value in kwargs.items() if key in params}


def _validate_downloaded_identity(
    app_name: str,
    input_apk: Path,
    package: str,
    candidate: VersionCandidate | None,
    *,
    arch: str | None = None,
    explicit_version: bool = False,
    provider: str = "unknown",
) -> apk_identity.ApkIdentity:
    # W1-08: apply the metadata signer pin at this download/staging
    # leg too -- previously only the build leg (downloader.py) and the
    # final gate checked it, so a wrongly-signed file could be staged
    # into the durable cache before anyone verified it.
    # HQ #7/#8: an explicit-version leg gates strictly (name AND
    # resolved versionCode; an unresolvable code stops the leg
    # instead of degrading to name-only), and unpinned apps must at
    # least carry a valid, uniform, non-empty signer set.
    # Provider-aware pin (PDCA P-06): F-Droid rebuilds carry the
    # F-Droid signer, never the developer pin.
    signer_pin = providers.signing_cert_sha256(app_name, provider)
    identity = apk_identity.validate_identity(
        input_apk,
        package,
        candidate,
        strict_version=explicit_version,
        require_signer=True,
        **({"expected_signing_cert_sha256": signer_pin} if signer_pin else {}),
        **_signer_observation_kwargs(app_name, provider),
    )
    apk_validation.validate_required_entries(
        input_apk, providers.required_apk_entries(app_name)
    )
    # Reject inputs whose native libraries cannot satisfy the configured
    # architecture here, while the caller can still fall back to the next
    # provider, instead of letting the patch step fail on the merged APK.
    # Archive integrity itself is enforced by the apk_cache gates every
    # download path passes before this validation, so only readable
    # archives are inspected for ABI coverage.
    if zipfile.is_zipfile(input_apk):
        apk_validation.validate_required_abi(input_apk, arch)
    logging.info(
        "🪪 Verified APK identity: package=%s versionName=%s versionCode=%s",
        identity.package_name,
        identity.version_name,
        identity.version_code or "unknown",
    )
    return identity


def _record_cached_download(
    app_name: str,
    package: str,
    arch: str,
    input_apk: Path,
    version: str,
) -> None:
    from src import provenance

    provenance.record(
        app_name,
        version,
        "cache",
        input_apk,
        arch,
        config={"package": package},
    )


def _restore_cached_candidate(
    app_name: str,
    package: str,
    arch: str,
    candidates: list[VersionCandidate],
    *,
    explicit_version: bool = True,
) -> tuple[Path, str] | None:
    """Restore an exact compatible APK before any provider network request."""
    for candidate in candidates:
        version = candidate.canonical
        if not version:
            continue
        if explicit_version and not candidate.code:
            discovered = versioning.discovered_version_code(package, version)
            if discovered:
                candidate = VersionCandidate(name=candidate.name, code=discovered)
            # No externally resolved code (viber 26.1.2.0, run
            # 48785185303: every resolver returned no-code and the
            # cached base APK was skipped, then all providers
            # failed).  The cached file was staged only after
            # passing the identity gate, and its own manifest
            # carries the versionCode: restore it and adopt that
            # code below, after package + versionName match, so
            # the strict gate still checks name AND code plus the
            # signer pin on the actual bytes.
        # AO2-SRC-02: pass the per-app arch so arch-unknown legacy
        # assets cannot restore as hits on this path (E3/C-A9).
        cached = apk_cache.restore(
            package,
            version,
            app_name,
            arch=arch,
            version_code=candidate.code,
        )
        if cached is None:
            continue
        try:
            if explicit_version and not candidate.code:
                identity = apk_identity.read_identity(cached)
                if (
                    identity.package_name != package
                    or not candidate.name_matches(identity.version_name)
                    or not identity.version_code
                ):
                    raise apk_identity.ApkIdentityError(
                        "cached APK identity "
                        f"{identity.package_name} "
                        f"{identity.version_name} "
                        f"({identity.version_code or '?'}) does not "
                        f"match requested {package} {version}"
                    )
                candidate = VersionCandidate(
                    name=candidate.name, code=identity.version_code
                )
            from src import provenance

            _validate_downloaded_identity(
                app_name,
                cached,
                package,
                candidate,
                arch=arch,
                explicit_version=explicit_version,
                # A cache hit keeps its original provider for the
                # provider-aware signer pin and observation registry
                # (an F-Droid rebuild must not face the developer
                # pin); unknown origin keeps the strict default.
                provider=provenance.cached_origin_provider(
                    package, version
                )
                or "unknown",
            )
        except (apk_identity.ApkIdentityError, apk_validation.ApkValidationError) as error:
            logging.warning(
                "APK cache returned an identity mismatch for %s %s: %s",
                app_name,
                version,
                error,
            )
            cached.unlink(missing_ok=True)
            # W1-06: also evict the remote asset, not just the local
            # file, so the rejected entry is not restored again.
            apk_cache.evict(package, version)
            continue
        _record_cached_download(app_name, package, arch, cached, version)
        logging.info(
            "⚡ Exact Base APK cache hit for %s v%s; skipping Google Play, "
            "Tailscale, and mirror providers",
            app_name,
            version,
        )
        return cached, version
    return None


def _restore_current_play_cache(
    app_name: str,
    package: str,
    arch: str,
    candidates: list[VersionCandidate],
) -> tuple[Path, str] | None:
    """Reuse the cached current Play APK for unrestricted patch policies.

    A metadata details request is tiny compared with downloading an APK. Exact
    patch versions continue to use the existing candidate cache path and never
    get overridden by the current Play release.
    """
    if any(candidate.canonical for candidate in candidates):
        return None
    current = google_play_metadata.current_release_identity(package)
    if current is None:
        logging.info(
            "Google Play current metadata unavailable for %s; continuing with normal routing",
            app_name,
        )
        return None
    logging.info(
        "🔎 Google Play current release for %s is %s; checking durable APK cache before download",
        app_name,
        current.describe(),
    )
    return _restore_cached_candidate(
        app_name, package, arch, [current], explicit_version=False
    )


def _record_play_download(
    app_name: str,
    package: str,
    arch: str,
    input_apk: Path,
    version: str,
) -> None:
    apk_cache.stage(
        input_apk,
        package,
        version,
        "aurora-google-play",
    )
    from src import provenance
    provenance.record(
        app_name,
        version,
        "aurora-google-play",
        input_apk,
        arch,
        config={"package": package},
    )


def _download_browser_candidate(
    app_name: str,
    package: str,
    candidate: VersionCandidate,
    output_dir: Path,
) -> tuple[Path, str]:
    """Download through the browser routes that app metadata still allows.

    ``excluded_providers`` is route-specific here: excluding Uptodown must
    not suppress the independent APKMirror browser route (viber has no
    Uptodown listing, but APKMirror carries it). The returned source is the
    resolver's own ``BrowserDownload.source`` so cache staging and
    provenance name the mirror that actually served the file.
    """
    excluded = providers.excluded_providers(app_name)
    available = {}
    if "uptodown" not in excluded:
        available["uptodown"] = (
            "browser-uptodown",
            browser_fallback.resolve_uptodown_download,
        )
    if "apkmirror" not in excluded:
        available["apkmirror"] = (
            "browser-apkmirror",
            browser_fallback.resolve_apkmirror_download,
        )
    # Browser routes are ordered by the app's download_priority (which
    # already applies primary promotion): an app whose primary provider
    # is APKMirror must not burn its browser attempts on Uptodown first
    # just because this stage used to hardcode that order. Selection
    # stays with the exclusion check above; routes the priority does not
    # mention keep their legacy order at the end.
    priority = providers.download_priority(app_name)
    ordered_names = [name for name in priority if name in available]
    ordered_names += [
        name
        for name in ("uptodown", "apkmirror")
        if name in available and name not in ordered_names
    ]
    routes = [available[name] for name in ordered_names]
    if not routes:
        raise browser_fallback.BrowserFallbackError(
            f"all browser fallback routes are excluded by app metadata for {app_name}"
        )

    errors: list[str] = []
    for expected_source, resolve in routes:
        try:
            spec = resolve(app_name, package, candidate)
        except browser_fallback.BrowserFallbackError as error:
            errors.append(f"{expected_source}: {error}")
            continue
        path = downloader.download_resource(
            spec.url,
            headers=spec.headers,
            validate_apk=False,
        )
        # No pre-merge: the identity gate below verifies the
        # container's modules and signer; merging first destroys
        # the signature it must check (gmail, 2026-12-26).
        path = browser_fallback.assert_apk_or_bundle(path)
        if path.parent.resolve() != output_dir.resolve():
            output_dir.mkdir(parents=True, exist_ok=True)
            target = output_dir / path.name
            if target.resolve() != path.resolve():
                shutil.move(str(path), str(target))
                path = target
        return path, spec.source or expected_source
    raise browser_fallback.BrowserFallbackError(
        "browser discovery failed: " + "; ".join(errors)
    )


def _warn_below_compatible_maximum(
    app_name: str,
    version: str,
    latest: VersionCandidate,
    *,
    origin: str = "fresh",
) -> None:
    """Make a below-maximum publication loud, never silent.

    The marker tail is machine-readable: record_download_status.py
    copies it into the per-leg download-status artifact, so the
    published-below-maximum fact survives outside the job log.
    The wording distinguishes a fresh download of an older
    compatible version (every route failed for the latest, then an
    older candidate was fetched) from an older cached version
    restored as the hybrid fallback; the marker tail itself is
    unchanged so record_download_status.py keeps parsing it.
    """
    detail = (
        "older cached version restored as the cache-first hybrid "
        "fallback"
        if origin == "cache"
        else "fresh download of an older compatible version after "
        "every route failed for the latest"
    )
    logging.warning(
        "⚠️ published below compatible maximum: %s < %s for %s "
        "(%s; the bundle-specified latest compatible version "
        "could not be fetched) "
        "below_compatible_maximum=%s compatible_maximum=%s",
        version,
        latest.canonical,
        app_name,
        detail,
        version,
        latest.canonical,
    )


def _is_below_compatible_maximum(
    version: str, latest: VersionCandidate
) -> bool:
    return not latest.name_matches(version) and version != (latest.code or "")


def _download(
    app_name: str,
    source: str,
    arch: str,
    *,
    skip_play: bool = False,
    _scope_candidates: list[VersionCandidate] | None = None,
    _resolved: tuple[str, Path, Path, list[VersionCandidate]] | None = None,
    _allow_hybrid: bool = True,
) -> tuple[Path, str]:
    if _resolved is not None:
        package, cli, bundle, candidates = _resolved
    else:
        package = providers.configured_package(app_name)
        if not package:
            raise RuntimeError(f"No package ID configured for {app_name}")
        # PDCA P-03 migration: drop phantom failure history recorded
        # for providers that were never attempted, before any ordering
        # or circuit decision reads it.  The refreshed state is saved
        # by flush_outcomes and merged by the persist job.
        try:
            providers.prune_phantom_health()
        except Exception as error:
            logging.warning(
                "⚠️  Provider health phantom prune failed for %s: %s",
                app_name,
                error,
            )
        _, cli, bundle = _find_tools(source)
        patch_candidates = utils.get_supported_version_candidates(package, str(cli), str(bundle))
        candidates = providers.resolve_patch_candidates(app_name, package, patch_candidates)
        if patch_candidates:
            logging.info(
                "🧩 Patch-compatible release identities for %s: %s",
                app_name,
                ", ".join(candidate.describe() for candidate in candidates),
            )
    if _scope_candidates is not None:
        candidates = _scope_candidates
    elif _allow_hybrid and len(candidates) > 1:
        # Cache-first hybrid (owner decision 2026-12-26): in
        # principle fetch what the bundle specifies -- the latest
        # compatible version first, through the providers.  An
        # older cached version may only win after that round has
        # actually failed, and then only with a loud warning.
        # Previously the cache restore below walked every
        # candidate before any provider ran, so "latest uncached,
        # older cached" published the older version forever and
        # silently (13 legs, 2026-12-25).
        latest, older = candidates[0], candidates[1:]
        resolved = (package, cli, bundle, candidates)
        if not skip_play:
            restored_latest = _restore_cached_candidate(
                app_name, package, arch, [latest]
            )
            if restored_latest is not None:
                return restored_latest
        older_cached = any(
            candidate.canonical
            and apk_cache.has_cached(
                package,
                candidate.canonical,
                app_name,
                arch=arch,
                version_code=candidate.code,
            )
            for candidate in older
        )
        if older_cached:
            logging.info(
                "🧩 %s: latest compatible %s is not cached but an older "
                "compatible version is; trying the bundle-specified "
                "latest through the providers first",
                app_name,
                latest.canonical,
            )
            try:
                result = _download(
                    app_name,
                    source,
                    arch,
                    skip_play=skip_play,
                    _scope_candidates=[latest],
                    _resolved=resolved,
                    _allow_hybrid=False,
                )
                # A configured pin/fallback inside a platform can
                # still return an older version from a latest-only
                # round; that publication is below the maximum and
                # must be warned about, never silent.
                if _is_below_compatible_maximum(result[1], latest):
                    _warn_below_compatible_maximum(
                        app_name, result[1], latest
                    )
                return result
            except Exception as error:
                if getattr(error, "japan_handoff", False):
                    raise
                logging.warning(
                    "⚠️ %s: fetching latest compatible %s failed (%s: %s); "
                    "falling back to the older cached version",
                    app_name,
                    latest.canonical,
                    type(error).__name__,
                    error,
                )
            restored_old = _restore_cached_candidate(
                app_name, package, arch, older
            )
            if restored_old is not None:
                _warn_below_compatible_maximum(
                    app_name, restored_old[1], latest, origin="cache"
                )
                return restored_old
            logging.warning(
                "⚠️ %s: older cached version could not be restored; "
                "continuing with the remaining compatible candidates",
                app_name,
            )
            result = _download(
                app_name,
                source,
                arch,
                skip_play=skip_play,
                _scope_candidates=older,
                _resolved=resolved,
                _allow_hybrid=False,
            )
            if _is_below_compatible_maximum(result[1], latest):
                _warn_below_compatible_maximum(app_name, result[1], latest)
            return result
        # No older cache to fall back to: the normal round already
        # walks candidates newest-first.  Delegate once so a
        # below-maximum outcome is still warned about, not silent.
        try:
            result = _download(
                app_name,
                source,
                arch,
                skip_play=skip_play,
                _scope_candidates=candidates,
                _resolved=resolved,
                _allow_hybrid=False,
            )
        except Exception as error:
            if getattr(error, "japan_handoff", False):
                raise
            # has_cached is name-only over a listing that can fail
            # transiently; if the full round failed, recheck the
            # older cache directly before giving up the leg, so a
            # false negative at the start cannot lose the fallback
            # the hybrid promises.  Still warned, never silent.
            restored_old = _restore_cached_candidate(
                app_name, package, arch, older
            )
            if restored_old is None:
                raise
            _warn_below_compatible_maximum(
                app_name, restored_old[1], latest, origin="cache"
            )
            return restored_old
        if _is_below_compatible_maximum(result[1], latest):
            _warn_below_compatible_maximum(app_name, result[1], latest)
        return result

    # Cache is authoritative only after package/version identity validation and
    # is therefore safe to check before any external APK origin. This is the
    # fastest path for repeated builds and avoids needless Play/Tailscale work.
    # Only the first candidate in scope may win from cache here: an
    # older cache hit at this point is exactly the silent
    # cache-first old-version path the hybrid abolishes (it would
    # also fire on a has_cached false negative).  The older-cache
    # fallback lives in the hybrid wrapper, after the latest round
    # fails, with a warning.
    if not skip_play:
        restored = _restore_cached_candidate(
            app_name, package, arch, candidates[:1]
        )
        if restored is not None:
            return restored

    identity_errors: list[str] = []
    platform_errors: list[str] = []
    identity_error_codes: list[str] = []
    platform_error_codes: list[str] = []

    def _error_suffix() -> str:
        parts: list[str] = []
        if platform_errors:
            parts.append(f"Provider errors: {'; '.join(platform_errors)}")
        if identity_errors:
            parts.append(f"Identity errors: {'; '.join(identity_errors)}")
        return (" " + ". ".join(parts)) if parts else ""

    def try_providers(
        scope_candidates: list[VersionCandidate] | None = None,
    ) -> tuple[Path, str] | None:
        # Candidate-major ordering (2027-01-01, messenger): the
        # caller scopes each provider round to ONE candidate, so a
        # provider success for an older candidate can never beat a
        # not-yet-tried route for the latest candidate.  The scope
        # is passed through to download_platform (its internal
        # candidate walk and cache restore obey it) and to the
        # identity gate below.
        scoped = candidates if scope_candidates is None else scope_candidates
        # W2-01: circuit-open providers (dead in recent runs/passes)
        # are skipped so the chain does not re-walk their full
        # failure path; the breaker can only skip, never succeed.
        chain, _skipped = provider_breaker.filter_chain(
            providers.download_priority(app_name), app=app_name
        )
        for platform in chain:
            cache_before = _cache_snapshot()
            result = downloader.download_platform(
                app_name,
                platform,
                str(cli),
                str(bundle),
                arch,
                version_candidates=scoped,
            )
            input_apk, version = result
            if not input_apk:
                result_code = getattr(result, "code", None)
                if result_code == "NO_PROVIDER_CONFIG":
                    # PDCA P-03: nothing was attempted.  Recording
                    # this skip as a failure fabricated phantom
                    # history that polluted ordering and opened the
                    # provider-wide circuit for unrelated apps.
                    provider_breaker.record_outcome(
                        platform,
                        False,
                        cause="no_provider_config",
                        app=app_name,
                    )
                    continue
                # HQ-H-14: a deterministic identity rejection is our
                # own gate's verdict, not a provider failure.
                if result_code in downloader.IDENTITY_ERROR_CODES:
                    provider_breaker.record_outcome(
                        platform, False, cause="identity", app=app_name
                    )
                else:
                    provider_breaker.record_outcome(
                        platform,
                        False,
                        cause=_failure_cause_for_code(result_code),
                        app=app_name,
                    )
                # A bare (None, None) used to erase why this platform
                # produced nothing; carry the reason into the final error.
                reason = getattr(result, "reason", None)
                if reason:
                    entry = f"{platform}: {reason}"
                    if entry not in platform_errors:
                        platform_errors.append(entry)
                if result_code:
                    platform_error_codes.append(result_code)
                continue
            version = str(version)
            try:
                candidate = _expected_candidate(app_name, platform, version, scoped)
                if candidate is None:
                    raise apk_identity.ApkIdentityError(
                        f"downloaded version {version} is not a patch-compatible "
                        "candidate or the configured pin"
                    )
                _validate_downloaded_identity(
                    app_name,
                    input_apk,
                    package,
                    candidate,
                    arch=arch,
                    # Explicit when the patch bundle declares versions,
                    # or a configured pin selected this version.
                    explicit_version=bool(scoped)
                    or _pinned_version_matches(app_name, platform, version),
                    provider=platform,
                )
            except (apk_identity.ApkIdentityError, apk_validation.ApkValidationError) as error:
                # HQ-H-14: the provider delivered bytes, and our own
                # identity gate rejected them deterministically --
                # that is not a provider outage and must not poison
                # the provider's health record.
                provider_breaker.record_outcome(
                    platform, False, cause="identity", app=app_name
                )
                identity_errors.append(f"{platform}: {error}")
                identity_error_codes.append(getattr(error, "code", "APK_VALIDATION_FAILED"))
                logging.error("❌ %s: rejecting mislabeled APK for %s: %s", platform, app_name, error)
                input_apk.unlink(missing_ok=True)
                downloader.remove_apk_origin(app_name, arch)
                for staged in _new_cache_entries(cache_before):
                    staged.unlink(missing_ok=True)
                continue
            # PDCA P-56: bytes served from the base-APK cache are
            # not this provider's success in this run.
            provider_breaker.record_outcome(
                platform,
                True,
                cause="cache" if getattr(result, "cached", False) else None,
                app=app_name,
            )
            return input_apk, version
        return None

    play_only = providers.google_play_only(app_name)
    # HQ-PORD: the per-app provider order decides Play's position --
    # Play heads the chain by default (and for google-play-first
    # policies); recorded per-app Play failures (or a metadata
    # provider_order override) demote it behind the module chain,
    # which the existing provider-first flow below then implements.
    play_first = providers.google_play_first(app_name) or (
        providers.provider_order(app_name)[:1] == (providers.GOOGLE_PLAY_PROVIDER,)
    )
    play_enabled = aurora_play.google_play_enabled(package)
    if play_only and not play_enabled:
        raise RuntimeError(
            f"Source policy for {app_name} requires Google Play, but Google Play is disabled"
        )
    if play_only and skip_play:
        raise RuntimeError(
            f"Source policy for {app_name} requires Google Play; refusing provider-only retry"
        )

    if play_only and play_enabled and not skip_play:
        restored_current = _restore_current_play_cache(
            app_name, package, arch, candidates
        )
        if restored_current is not None:
            return restored_current

    def try_play(
        scope_candidates: list[VersionCandidate] | None,
    ) -> tuple[Path, str] | None:
        """Try Google Play for ONE candidate scope (candidate-major)."""
        if not play_enabled or skip_play:
            return None
        # A candidate may carry alternate_codes: sibling versionCodes a
        # provider listed without ABI metadata (threads). Try each
        # sibling as its own exact-versionCode candidate; the identity
        # validation below (code + arch) rejects a wrong-ABI sibling
        # and the loop moves on to the next code.
        play_candidates_to_try = []
        for candidate in scope_candidates or []:
            play_candidates_to_try.append(candidate)
            for alternate in candidate.alternate_codes:
                play_candidates_to_try.append(
                    VersionCandidate(name=candidate.name, code=alternate)
                )
        if not play_candidates_to_try:
            play_candidates_to_try = [None]
        for play_candidate in play_candidates_to_try:
            play_input: Path | None = None
            try:
                # AO2-X-05: thread the per-app arch through so v7a/TV
                # Google-Play-only apps do not fetch the arm64 build.
                # W1-08: verify the signer inside the Play legs as
                # well, not only in the post-download gate below. The
                # kwarg is passed only when a pin is configured, so
                # unpinned apps keep the historical call shape.
                play_signer = providers.signing_cert_sha256(app_name)
                play_input = aurora_play.download_candidate(
                    package,
                    play_candidate,
                    Path("."),
                    arch=arch,
                    **(
                        {"expected_signing_cert_sha256": play_signer}
                        if play_signer
                        else {}
                    ),
                )
                if not apk_cache.is_valid_apk_archive(play_input):
                    play_input.unlink(missing_ok=True)
                    raise RuntimeError("Google Play returned a corrupt APK archive")
                gate_candidate = play_candidate
                if gate_candidate is not None and not gate_candidate.code:
                    discovered = versioning.discovered_version_code(
                        package, gate_candidate.canonical
                    )
                    if discovered:
                        gate_candidate = VersionCandidate(
                            name=gate_candidate.name, code=discovered
                        )
                identity = _validate_downloaded_identity(
                    app_name,
                    play_input,
                    package,
                    gate_candidate,
                    arch=arch,
                    explicit_version=play_candidate is not None,
                    provider=providers.GOOGLE_PLAY_PROVIDER,
                )
                version = identity.version_name or identity.version_code or "unknown"
                _record_play_download(
                    app_name,
                    package,
                    arch,
                    play_input,
                    version,
                )
                logging.info("✅ Google Play selected as APK origin for %s v%s", app_name, version)
                provider_breaker.record_outcome(
                    providers.GOOGLE_PLAY_PROVIDER, True, app=app_name
                )
                return play_input, version
            except (apk_identity.ApkIdentityError, apk_validation.ApkValidationError) as error:
                # HQ-PORD/FB-08: our identity gate rejected Play's
                # bytes -- visible, but never a Play demotion.
                provider_breaker.record_outcome(
                    providers.GOOGLE_PLAY_PROVIDER,
                    False,
                    cause="identity",
                    app=app_name,
                )
                if play_input is not None:
                    play_input.unlink(missing_ok=True)
                identity_errors.append(f"aurora-google-play: {error}")
                identity_error_codes.append(getattr(error, "code", "APK_VALIDATION_FAILED"))
                if play_only:
                    raise RuntimeError(
                        f"Google Play-only source failed identity validation for {app_name}: {error}"
                    ) from error
                logging.warning(
                    "⚠️  Google Play release does not match requested release %s for %s: %s; "
                    "trying next candidate or fallback downloaders",
                    play_candidate.describe() if play_candidate else "current",
                    app_name,
                    error,
                )
            except Exception as error:
                provider_breaker.record_outcome(
                    providers.GOOGLE_PLAY_PROVIDER,
                    False,
                    cause=_play_failure_cause(error),
                    app=app_name,
                )
                if play_input is not None:
                    play_input.unlink(missing_ok=True)
                if play_only:
                    raise RuntimeError(
                        f"Google Play-only source failed for {app_name}: {type(error).__name__}: {error}"
                    ) from error
                # The aggregated Play failure used to survive only as a
                # warning line; record it so the final exception shows that
                # the Play rescue route was tried and why it failed.
                identity_errors.append(f"aurora-google-play: {error}")
                identity_error_codes.append(getattr(error, "code", "APK_VALIDATION_FAILED"))
                logging.warning(
                    "⚠️  Google Play rescue download failed for %s (%s): %s: %s; "
                    "trying next candidate or fallback downloaders",
                    app_name,
                    play_candidate.describe() if play_candidate else "current",
                    type(error).__name__,
                    error,
                )
        return None

    # Candidate-major ordering (2027-01-01, messenger below-maximum
    # defect): every route for one candidate is exhausted before
    # the next (older) candidate is tried.  The old route-major
    # order let Play succeed on an older candidate before the
    # providers were ever asked for the latest (play-first), and
    # let providers succeed on an older candidate before Play was
    # asked for the latest (provider-first) -- publishing below
    # the compatible maximum while a latest route remained untried.
    # Within one candidate the per-app Play position still decides
    # which route goes first (HQ-PORD).
    scopes: list[list[VersionCandidate] | None] = (
        [[candidate] for candidate in candidates] if candidates else [None]
    )
    japan_handoff_requested = False

    def request_japan_handoff_once() -> None:
        # Known region-bound apps should not spend time on a network
        # route that is known to be unusable. The workflow owns
        # Tailscale setup; this process only requests the handoff.
        # Once Tailscale is active the same common code runs.  The
        # request point is preserved per ordering: provider-first
        # apps run their first provider round before it, play-first
        # apps request it before Play.
        nonlocal japan_handoff_requested
        if japan_handoff_requested or not play_enabled or skip_play:
            return
        japan_handoff_requested = True
        _request_japan_first_handoff(app_name)

    # Final fallbacks (justapk/apkeep/fdroid-archive, then the
    # browser routes) live INSIDE the candidate scope
    # (2027-01-01 judicial order): for each candidate the order
    # is Play -> providers -> final fallback -> browser (with the
    # per-app Play position preserved), and only when every route
    # for the latest candidate has failed may an older candidate
    # win.  The old placement after the candidate loop let an
    # older candidate succeed via Play/providers while the latest
    # candidate's fallback/browser routes were never tried.
    # Play-only apps never reach the fallbacks (source policy),
    # and a disabled Play policy keeps refusing mirror fallback
    # after the loop, exactly as before.
    fallback_errors: list[str] = []
    fallback_version_unresolved = False

    def try_final_fallback(
        scope: list[VersionCandidate] | None,
    ) -> tuple[Path, str] | None:
        nonlocal fallback_version_unresolved
        if play_only or not play_enabled:
            return None
        scoped = scope or []
        version = (
            scoped[0].canonical
            if scoped
            else _resolve_fallback_version(app_name, package, candidates)
        )
        if not version:
            fallback_version_unresolved = True
            return None
        # HQ #7: route through _expected_candidate so the fallback
        # gate gets the same code resolution (candidate code,
        # discovered code, live Play resolution, raw dropped) as
        # the provider gate; the strict gate below then stops the
        # leg if no code resolved.  Scoped to THIS candidate, so a
        # fallback success can only ever serve the candidate whose
        # Play/provider routes just failed.
        fallback_candidate = _expected_candidate(
            app_name, "fallback", version, scoped or candidates
        ) or VersionCandidate(name=version)
        # PDCA P-85: excluded_providers binds the last-resort routes
        # too, including the opaque justapk/apkeep tools.
        allowed_routes = _final_fallback_routes(app_name)
        for fallback_name, fallback_downloader in (
            (
                "justapk",
                lambda pkg, ver, out: downloader.download_with_justapk(
                    pkg, ver, out, arch=arch
                ),
            ),
            ("apkeep", downloader.download_with_apkeep),
            ("fdroid-archive", downloader.download_from_fdroid_archive),
        ):
            if fallback_name not in allowed_routes:
                logging.info(
                    "⏭️  %s fallback barred by excluded_providers for %s",
                    fallback_name,
                    app_name,
                )
                continue
            input_apk: Path | None = None
            try:
                # These tools were called with no shared budget: justapk had
                # no timeout at all and apkeep's own default (1800s) exceeds
                # the download phase. Run each under the common attempt/run
                # budget seam (C1-03 leg 2); a TimeoutError lands in the
                # generic handler below like any other fallback failure.
                input_apk = downloader.call_with_budget(
                    lambda: fallback_downloader(package, version, Path(".")),
                    f"{fallback_name} fallback for {app_name}",
                )
                if not apk_cache.is_valid_apk_archive(input_apk):
                    input_apk.unlink(missing_ok=True)
                    raise RuntimeError("returned HTML or a corrupt APK archive")
                _validate_downloaded_identity(
                    app_name,
                    input_apk,
                    package,
                    fallback_candidate,
                    arch=arch,
                    explicit_version=True,
                    # justapk/apkeep hide their internal origin, so a
                    # signer seen through them proves nothing about a
                    # concrete provider; the F-Droid routes are concrete
                    # (and need their name for the provider-aware pin).
                    provider=(
                        fallback_name
                        if fallback_name in {"fdroid", "fdroid-archive"}
                        else "unknown"
                    ),
                )
            except (apk_identity.ApkIdentityError, apk_validation.ApkValidationError) as error:
                if input_apk is not None:
                    input_apk.unlink(missing_ok=True)
                identity_errors.append(f"{fallback_name}: {error}")
                identity_error_codes.append(getattr(error, "code", "APK_VALIDATION_FAILED"))
                fallback_errors.append(f"{fallback_name}: {error}")
                logging.warning("⚠️  %s fallback returned a mismatched APK for %s: %s", fallback_name, app_name, error)
                continue
            except Exception as error:
                if input_apk is not None:
                    input_apk.unlink(missing_ok=True)
                fallback_errors.append(f"{fallback_name}: {type(error).__name__}: {error}")
                logging.warning("⚠️  %s fallback failed for %s: %s", fallback_name, app_name, error)
                continue

            apk_cache.stage(
                input_apk,
                package,
                version,
                fallback_name,
            )
            from src import provenance
            provenance.record(
                app_name,
                version,
                fallback_name,
                input_apk,
                arch,
                config={"package": package},
            )
            return input_apk, version

        # The browser helper applies excluded_providers per route, so an
        # Uptodown exclusion no longer suppresses the APKMirror route. Until a
        # route resolves, errors are attributed to the generic browser stage;
        # afterwards browser_name is the serving route's own source.
        browser_name = "browser"
        browser_input: Path | None = None
        try:
            browser_input, browser_name = downloader.call_with_budget(
                lambda: _download_browser_candidate(
                    app_name,
                    package,
                    fallback_candidate,
                    Path("."),
                ),
                f"browser fallback for {app_name}",
            )
            if not apk_cache.is_valid_apk_archive(browser_input):
                browser_input.unlink(missing_ok=True)
                raise RuntimeError("returned HTML or a corrupt APK archive")
            _validate_downloaded_identity(
                app_name,
                browser_input,
                package,
                fallback_candidate,
                arch=arch,
                explicit_version=True,
                provider=browser_name,
            )
            apk_cache.stage(
                browser_input,
                package,
                version,
                browser_name,
            )
            from src import provenance
            provenance.record(
                app_name,
                version,
                browser_name,
                browser_input,
                arch,
                config={"package": package},
            )
            logging.info("✅ %s selected as final APK origin for %s v%s", browser_name, app_name, version)
            return browser_input, version
        except (apk_identity.ApkIdentityError, apk_validation.ApkValidationError) as error:
            if browser_input is not None:
                browser_input.unlink(missing_ok=True)
            identity_errors.append(f"{browser_name}: {error}")
            identity_error_codes.append(getattr(error, "code", "APK_VALIDATION_FAILED"))
            fallback_errors.append(f"{browser_name}: {error}")
            logging.warning("⚠️  %s returned a mismatched APK for %s: %s", browser_name, app_name, error)
        except Exception as error:
            if browser_input is not None:
                browser_input.unlink(missing_ok=True)
            fallback_errors.append(
                f"{browser_name}: {type(error).__name__}: {utils.safe_text_for_log(error)}"
            )
            logging.warning(
                "⚠️  %s fallback failed for %s: %s",
                browser_name,
                app_name,
                utils.safe_text_for_log(error),
            )
        return None

    for scope in scopes:
        if play_only:
            request_japan_handoff_once()
            play_result = try_play(scope)
            if play_result is not None:
                return play_result
            continue
        if skip_play:
            provider_result = try_providers(scope)
            if provider_result is not None:
                return provider_result
            fallback_result = try_final_fallback(scope)
            if fallback_result is not None:
                return fallback_result
            continue
        if not play_first:
            # Provider-chain apps prefer public providers for this
            # candidate; Play is the rescue for the same candidate,
            # before any older candidate is considered.
            provider_result = try_providers(scope)
            if provider_result is not None:
                return provider_result
            if play_enabled:
                # Same condition as the pre-candidate-major code
                # (provider-first, after the provider round, when
                # Play is enabled): _restore_current_play_cache
                # itself returns None whenever patch candidates
                # exist, so calling it per scope is equivalent to
                # the old single call -- the unrestricted scope
                # (candidates empty) is the only one that can hit.
                restored_current = _restore_current_play_cache(
                    app_name, package, arch, candidates
                )
                if restored_current is not None:
                    return restored_current
            request_japan_handoff_once()
            play_result = try_play(scope)
            if play_result is not None:
                return play_result
            fallback_result = try_final_fallback(scope)
            if fallback_result is not None:
                return fallback_result
            continue
        # Play-first: Play for this candidate, then every provider
        # scoped to this same candidate; only when both fail may
        # the next (older) candidate be tried.
        request_japan_handoff_once()
        play_result = try_play(scope)
        if play_result is not None:
            return play_result
        provider_result = try_providers(scope)
        if provider_result is not None:
            return provider_result
        fallback_result = try_final_fallback(scope)
        if fallback_result is not None:
            return fallback_result

    if skip_play:
        logging.info(
            "⏭️  Final Tailscale rescue skips Google Play and retries provider/CDN origins only for %s",
            app_name,
        )
    elif not play_enabled:
        logging.info(
            "⏭️  Google Play disabled by repository policy for %s; using configured provider only",
            app_name,
        )

    if not play_enabled:
        raise RuntimeError(
            f"Configured GitHub-only provider failed for {app_name}; "
            f"refusing mirror fallback.{_error_suffix()}"
        )
    if fallback_version_unresolved:
        raise RuntimeError(
            f"Could not resolve a fallback version for {app_name}.{_error_suffix()}"
        )

    detail_parts: list[str] = []
    if platform_errors:
        detail_parts.append(
            f"provider errors: {'; '.join(platform_errors)}"
        )
    if identity_errors:
        detail_parts.append(
            f"identity errors: {'; '.join(identity_errors)}"
        )
    if fallback_errors:
        detail_parts.append("; ".join(fallback_errors))
    detail = "; ".join(detail_parts)
    # W2-65: aggregate the structured codes gathered along the way
    # (computed here, before the escalation decision below, so the
    # decision can use it -- HQ-C-01).
    if identity_errors and not platform_errors:
        final_code = (
            identity_error_codes[-1]
            if identity_error_codes
            else "APK_VALIDATION_FAILED"
        )
    elif (
        platform_error_codes
        and not identity_errors
        and len(set(platform_error_codes)) == 1
    ):
        final_code = platform_error_codes[0]
    elif identity_errors and all(
        code in downloader.IDENTITY_ERROR_CODES for code in platform_error_codes
    ):
        final_code = "APK_VALIDATION_FAILED"
    else:
        final_code = "APK_DOWNLOAD_FAILED"
    if final_code in downloader.IDENTITY_ERROR_CODES:
        # HQ-C-01: deterministic rejection -- re-downloading the same
        # bytes through a different egress cannot change the verdict,
        # so neither the in-process Tailscale retry below nor the
        # workflow's later stages may escalate this failure.
        logging.error(
            "🛑 %s: deterministic rejection (%s); not escalating to "
            "egress/rescue retries",
            app_name,
            final_code,
        )
    elif _final_tailscale_provider_retry_enabled(app_name):
        logging.warning(
            "🛟 All normal provider/CDN paths failed for %s; trying them once more through Tailscale JP",
            app_name,
        )
        try:
            _enable_unique_japan_exit_node()
            os.environ["MORPHE_TAILSCALE_PROVIDER_RETRY"] = "1"
            # Preserve the candidate scope: a latest-only hybrid
            # round must retry the latest version through Tailscale,
            # not restore an older cached version and call it the
            # retry's success.
            return _download(
                app_name,
                source,
                arch,
                skip_play=True,
                _scope_candidates=candidates,
                _resolved=(package, cli, bundle, candidates),
                _allow_hybrid=False,
            )
        except Exception as error:
            logging.warning(
                "⚠️  Final Tailscale provider retry failed for %s: %s",
                app_name,
                utils.safe_text_for_log(error),
            )
            detail = f"{detail}; tailscale-provider-retry: {type(error).__name__}: {utils.safe_text_for_log(error)}"
        finally:
            os.environ.pop("MORPHE_TAILSCALE_PROVIDER_RETRY", None)

    # Emit the verdict as a machine-readable marker (consumed by
    # record_download_status.py) instead of leaving classification
    # to prose scraping of this message.
    logging.error("❌ download_error_code=%s", final_code)
    failure = RuntimeError(f"all APK fallbacks failed for {app_name}: {detail}")
    failure.code = final_code  # type: ignore[attr-defined]
    raise failure


def _configured_arch(app_name: str, source: str) -> str:
    config = json.loads(Path("arch-config.json").read_text(encoding="utf-8"))
    for entry in config:
        if entry.get("app_name") == app_name and entry.get("source") == source:
            arches = entry.get("arches") or entry.get("arch")
            if isinstance(arches, str):
                return arches
            if isinstance(arches, list) and arches:
                return str(arches[0])
    # Default matches src/__main__.py's primary build target (arm64-v8a,
    # with its universal retry as the fallback). Returning "universal" here
    # would leave the ABI gate in _validate_downloaded_identity a no-op for
    # every unregistered app. Apps that genuinely need another architecture
    # are registered in arch-config.json, as the armeabi-v7a entries are.
    return "arm64-v8a"


def _write_leg_outcome(code: str | None) -> None:
    """Record this stage's outcome in machine-readable form (HQ-C-01).

    The workflow's Japan/rescue stage conditions read the primary
    step's ``deterministic_rejection`` output, so a byte-determined
    rejection cannot escalate to stages that would only re-download
    and re-reject the same bytes.  The JSON file mirrors the same
    verdict for the later stages sharing this workspace.
    """
    deterministic = code in downloader.IDENTITY_ERROR_CODES
    # Budget-stall fix: attach the budget consumption ledger so a
    # stall (or any heavy consumer) is visible in the leg record
    # instead of vanishing into an unexplained timeout.
    run_budget.record_consumption("leg_outcome")
    try:
        write_text_atomic(
            Path("download-leg-outcome.json"),
            json.dumps(
                {
                    "download_error_code": code,
                    "deterministic_rejection": deterministic,
                    "budget": run_budget.budget_ledger(),
                }
            )
            + "\n",
        )
    except OSError as error:
        logging.warning("Could not write leg outcome: %s", error)
    github_output = os.getenv("GITHUB_OUTPUT", "").strip()
    if github_output:
        try:
            with open(github_output, "a", encoding="utf-8") as handle:
                handle.write(
                    "deterministic_rejection="
                    f"{'true' if deterministic else 'false'}\n"
                )
                handle.write(f"download_error_code={code or ''}\n")
        except OSError as error:
            logging.warning("Could not write step outputs: %s", error)


def main() -> None:
    app_name = os.environ["APP_NAME"]
    source = os.environ["SOURCE"]
    # P-07: explicit, not import-time.  This loads the upstream
    # bundle through the CLI (child environment is credential-free
    # via src.utils.run_process) and adjusts only this ephemeral
    # working copy's provider version pins.
    from src import upstream_policy

    upstream_policy.prepare_runtime_policy()
    arch = os.environ.get("ARCH") or _configured_arch(app_name, source)
    # One budget for this entire download invocation, shared by every
    # platform chain, the Play path, the fallback tools and the
    # recursive Tailscale retry (C1-03 / C7-01).  HQ-C-03: the budget
    # is leg-level -- begin_download_run anchors to the leg deadline
    # left by the primary stage (env / workspace file) when one
    # exists, instead of re-anchoring a fresh budget per stage.
    run_budget.begin_download_run()
    try:
        input_apk, version = _download(app_name, source, arch)
    except BaseException as error:
        _write_leg_outcome(getattr(error, "code", None))
        raise
    finally:
        # W2-01: persist this pass's provider outcomes for the
        # persist job's cross-run merge (and for the next pass in
        # this workspace), whatever the download outcome was.
        provider_breaker.flush_outcomes(
            Path(provider_breaker.OUTCOMES_DIRNAME), app_name, source
        )
    _write_leg_outcome(None)
    output_dir = Path("base-apk-input")
    output_dir.mkdir(parents=True, exist_ok=True)
    target = output_dir / f"{app_name}-{source}-{arch}{input_apk.suffix.lower()}"
    shutil.copy2(input_apk, target)
    scan_dir = Path("base-apk-scan-out")
    scan_dir.mkdir(parents=True, exist_ok=True)
    scan_target = scan_dir / f"{app_name}-{source}-{arch}{input_apk.suffix.lower()}"
    shutil.copy2(input_apk, scan_target)
    if input_apk.resolve() not in {target.resolve(), scan_target.resolve()}:
        input_apk.unlink(missing_ok=True)
    for leftover in Path(".").glob("cached-*.apk"):
        leftover.unlink(missing_ok=True)
    metadata_path = Path("build-metadata/apk-sources.json")
    metadata_path.parent.mkdir(parents=True, exist_ok=True)
    metadata = json.loads(metadata_path.read_text(encoding="utf-8")) if metadata_path.exists() else []
    metadata = [item for item in metadata if not (
        item.get("app_name") == app_name
        and item.get("patch_source") == source
        and item.get("architecture") == arch
    )]
    write_text_atomic(
        metadata_path, json.dumps(metadata, ensure_ascii=False, indent=2) + "\n"
    )
    # R7-B-12: the rewrite above strips the entry provenance.record()
    # wrote during _download() (it drops every entry for this app /
    # source / arch so only the current version survives).  Re-assert
    # it HERE, explicitly, instead of relying on an atexit flush —
    # atexit never fires on SIGTERM/SIGKILL, so a timeout kill after
    # the rewrite used to leave the provenance silently stripped.
    from src import provenance

    provenance.flush_pending_entries()
    # W1-05: record the downloaded file's own versionCode alongside the
    # version name so the build leg's identity gate can verify the code
    # too, instead of trusting the provider-reported name alone.
    version_code: str | None = None
    try:
        version_code = apk_identity.read_identity(target).version_code
    except Exception as error:  # identity is re-verified downstream anyway
        logging.warning("could not read versionCode for manifest: %s", error)
    # PDCA P-06: hand the serving provider to the build leg so its
    # final identity gate applies the provider-aware signer pin
    # (F-Droid rebuilds are not developer-signed).
    provider = provenance.recorded_provider(app_name, arch, version)
    manifest = {
        "app_name": app_name,
        "source": source,
        "arch": arch,
        "version": version,
        "version_code": version_code,
        "provider": provider,
        "path": str(target),
        # Audit B-04: record the base file's SHA-256 so the release
        # gate can bind scan results to the actual bytes, not just to
        # a file name (the final gate already does this; the base
        # gate was name-only).
        "sha256": _sha256_file(target),
    }
    write_text_atomic(
        output_dir / "manifest.json", json.dumps(manifest, indent=2) + "\n"
    )
    logging.info("Downloaded %s v%s from the provider chain into %s", app_name, version, target)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    main()
