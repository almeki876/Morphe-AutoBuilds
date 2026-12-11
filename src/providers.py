"""Central registry for APK download providers.

Provider order, display metadata, module bindings, and provider-specific
request settings live here so adding or reordering a provider is a one-file
change.
"""

from __future__ import annotations

import json
import logging
import re
from pathlib import Path
from types import ModuleType

from src import apkcombo, apkmirror_latest, apkpure, aptoide, github, softonic
from src import androidapksfree_resolver, fdroid_resolver
from src import uptodown_exact as uptodown
from src.versioning import VersionCandidate


DOWNLOAD_PRIORITY = (
    "apkmirror",
    "apkpure",
    "uptodown",
    "softonic",
    "aptoide",
    "apkcombo",
)

# HQ-PORD (さき 2026-12-10 15:29-15:31): provider order is per-app.
# Google Play is a chain position even though it is not a MODULES
# provider (its download path is aurora_play in scripts/download_apks).
GOOGLE_PLAY_PROVIDER = "google-play"
#: Preferred providers, in default order: Play first, then the
#: per-app-ordered APKMirror/GitHub/F-Droid trio.
PREFERRED_PROVIDERS = (GOOGLE_PLAY_PROVIDER, "apkmirror", "github", "fdroid")
#: Failures with zero successes at/above this count are a
#: *demonstrated* failure for that (app, provider): the only evidence
#: on which a provider (notably Google Play) may be demoted for an app.
DEMOTION_MIN_FAILURES = 2

# Prefer package-addressed machine-readable metadata for patch identity
# enrichment. More resolvers can opt in by exposing resolve_candidate_identities.
IDENTITY_RESOLUTION_PRIORITY = (
    "fdroid",
    "apkpure",
    "uptodown",
    "androidapksfree",
)

PRIMARY_PROVIDER_KEY = "primary"
# Resolve the metadata directory from this module's location (the
# repository root is src/'s parent), not from the process CWD
# (audit B observation): CI steps and ad-hoc tooling invoke the
# download code from varying working directories, and a CWD-relative
# path silently read a different -- or empty -- metadata set there.
APP_METADATA_DIR = Path(__file__).resolve().parent.parent / "app-metadata"
DEFAULT_SOURCE_POLICY = "provider-chain"
SOURCE_POLICIES = frozenset(
    {DEFAULT_SOURCE_POLICY, "google-play-first", "google-play-only"}
)

MODULES: dict[str, ModuleType] = {
    "github": github,
    "apkmirror": apkmirror_latest,
    "apkpure": apkpure,
    "uptodown": uptodown,
    "softonic": softonic,
    "aptoide": aptoide,
    "apkcombo": apkcombo,
    "fdroid": fdroid_resolver,
    "androidapksfree": androidapksfree_resolver,
}

#: Global default chain shape: preferred providers first, then every
#: other known provider as fallback.  NOTHING is banned by ordering;
#: a provider leaves an app's chain only via the pre-existing
#: ``excluded_providers`` metadata or ``google_play_enabled: false``.
DEFAULT_PROVIDER_ORDER = tuple(
    dict.fromkeys([*PREFERRED_PROVIDERS, *DOWNLOAD_PRIORITY, *MODULES])
)

DETAILS = {
    "apkmirror": ("APKMirror", "https://www.apkmirror.com/"),
    "apkpure": ("APKPure", "https://apkpure.com/"),
    "uptodown": ("Uptodown", "https://en.uptodown.com/android"),
    "softonic": ("Softonic", "https://en.softonic.com/android"),
    "aptoide": ("Aptoide", "https://en.aptoide.com/"),
    "apkcombo": ("APKCombo", "https://apkcombo.com/"),
    "fdroid": ("F-Droid", "https://f-droid.org/"),
    "androidapksfree": ("AndroidAPKsFree", "https://androidapksfree.com/"),
    "github": ("GitHub", "https://github.com/"),
    "cache": ("GitHub Base APK Cache", ""),
}

# These providers can search from a package ID without a hand-maintained slug.
AUTO_CONFIG_PROVIDERS = frozenset(
    {"apkmirror", "apkpure", "aptoide", "apkcombo"}
)

# Search existing app configs in deterministic order when deriving a package ID.
CONFIG_SOURCE_PRIORITY = (
    "apkmirror",
    "apkpure",
    "uptodown",
    "aptoide",
    "github",
)


def load_app_metadata(app_name: str) -> dict:
    """Load provider-neutral package/source policy metadata for one app."""
    path = APP_METADATA_DIR / f"{app_name}.json"
    if not path.is_file():
        return {}
    try:
        metadata = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise ValueError(f"invalid app metadata {path}: {error}") from error
    if not isinstance(metadata, dict):
        raise ValueError(f"app metadata must be an object: {path}")
    package = metadata.get("package")
    if not isinstance(package, str) or not package.strip():
        raise ValueError(f"app metadata has no package ID: {path}")
    policy = metadata.get("source_policy", DEFAULT_SOURCE_POLICY)
    if policy not in SOURCE_POLICIES:
        raise ValueError(
            f"invalid source_policy {policy!r} in {path}; "
            f"expected one of {', '.join(sorted(SOURCE_POLICIES))}"
        )
    required_entries = metadata.get("required_apk_entries", [])
    if not isinstance(required_entries, list) or not all(
        isinstance(value, str) and value.strip() for value in required_entries
    ):
        raise ValueError(f"invalid required_apk_entries in {path}")
    merge_split_bundles = metadata.get("merge_split_bundles_with_apkeditor", False)
    if not isinstance(merge_split_bundles, bool):
        raise ValueError(
            f"invalid merge_split_bundles_with_apkeditor in {path}; expected a boolean"
        )
    cert = metadata.get("signing_cert_sha256")
    # A pin is one digest, or a list of digests for a genuine key
    # rotation (APK Signature Scheme v3.1): the genuine file then
    # carries every listed signer at once, and verification requires
    # the module's signer set to equal the pinned set exactly.
    cert_values = cert if isinstance(cert, list) else [cert]
    if cert is not None and (
        not cert_values
        or len(set(cert_values)) != len(cert_values)
        or any(
            not isinstance(value, str)
            or len(_normalize_cert_sha256(value)) != 64
            for value in cert_values
        )
    ):
        raise ValueError(
            f"invalid signing_cert_sha256 in {path}; expected a 64-digit hex "
            "SHA-256 or a list of distinct 64-digit hex SHA-256 digests"
        )
    require_japanese = metadata.get("require_japanese", True)
    if not isinstance(require_japanese, bool):
        raise ValueError(
            f"invalid require_japanese in {path}; expected a boolean"
        )
    excluded = metadata.get("excluded_providers", [])
    if not isinstance(excluded, list) or not all(
        isinstance(value, str) and value.strip() for value in excluded
    ):
        raise ValueError(f"invalid excluded_providers in {path}")
    unknown = [value for value in excluded if value not in MODULES]
    if unknown:
        raise ValueError(
            f"unknown excluded_providers in {path}: {', '.join(unknown)}; "
            f"expected provider names from {', '.join(sorted(MODULES))}"
        )
    provider_order = metadata.get("provider_order", [])
    if not isinstance(provider_order, list) or not all(
        isinstance(value, str) and value.strip() for value in provider_order
    ):
        raise ValueError(f"invalid provider_order in {path}")
    known_order_names = {GOOGLE_PLAY_PROVIDER, *MODULES}
    unknown_order = [value for value in provider_order if value not in known_order_names]
    if unknown_order:
        raise ValueError(
            f"unknown provider_order in {path}: {', '.join(unknown_order)}; "
            f"expected provider names from {', '.join(sorted(known_order_names))}"
        )
    if len(provider_order) != len(set(provider_order)):
        raise ValueError(f"duplicate provider_order entries in {path}")
    return metadata


def merge_split_bundles_with_apkeditor(app_name: str) -> bool:
    """Return whether this app's split bundles need an APKEditor merge."""
    metadata = load_app_metadata(app_name)
    return bool(metadata.get("merge_split_bundles_with_apkeditor", False))


def source_policy(app_name: str) -> str:
    """Return the app's provider-neutral APK source policy."""
    metadata = load_app_metadata(app_name)
    return str(metadata.get("source_policy", DEFAULT_SOURCE_POLICY))


def google_play_enabled(app_name: str) -> bool:
    """Return whether Google Play may be used for this app.

    A7-04: the policy used to live as a hardcoded package set in
    ``src/aurora_play.py`` (``GITHUB_ONLY_PACKAGES``), invisible to
    config and validation.  It now lives in app metadata:
    ``"google_play_enabled": false``.  Defaults to ``True``.
    """
    return bool(load_app_metadata(app_name).get("google_play_enabled", True))


def app_name_for_package(package: str) -> str | None:
    """Return the app whose metadata declares this package ID, if any."""
    if not package:
        return None
    if not APP_METADATA_DIR.is_dir():
        return None
    for path in sorted(APP_METADATA_DIR.glob("*.json")):
        try:
            metadata = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if isinstance(metadata, dict) and metadata.get("package") == package:
            return path.stem
    return None


def google_play_only(app_name: str) -> bool:
    """Return whether non-Play APK origins are forbidden for this app."""
    return source_policy(app_name) == "google-play-only"


def google_play_first(app_name: str) -> bool:
    """Return whether Play must be attempted before public APK providers."""
    return source_policy(app_name) in {"google-play-first", "google-play-only"}


def excluded_providers(app_name: str) -> tuple[str, ...]:
    """Return providers removed from this app's download routes by metadata.

    Some apps have no usable page on a provider at all (for example no
    Uptodown listing), so every build would otherwise burn minutes walking
    that provider's search/fallback space before failing. Excluded providers
    are removed from both the provider chain and the last-resort fallbacks.
    """
    values = load_app_metadata(app_name).get("excluded_providers", [])
    if not isinstance(values, list) or not all(
        isinstance(value, str) and value.strip() for value in values
    ):
        raise ValueError(f"invalid excluded_providers for {app_name}")
    return tuple(dict.fromkeys(value.strip() for value in values))


def _normalize_cert_sha256(value: str) -> str:
    """Normalize a cert digest to lowercase hex, dropping separators.

    Mirrors ``apk_identity.normalize_cert_sha256`` (kept local to
    avoid an import cycle): ``apksigner verify --print-certs`` prints
    digests colon-separated, and that natural format must be accepted
    wherever a pin is recorded.
    """
    return re.sub(r"[^0-9a-fA-F]", "", value).lower()


def signing_cert_sha256(app_name: str) -> str | tuple[str, ...] | None:
    """Return the pinned original signer certificate(s) for an app, if any.

    The value comes from ``signing_cert_sha256`` in the app metadata and
    is the SHA-256 digest of the certificate the genuine publisher signs
    with. It is returned normalized (lowercase hex, no colons), matching
    ``apk_identity.normalize_cert_sha256``. Downloads are verified
    against it fail-closed (see ``apk_identity.verify_signing_cert``);
    apps without a pin skip the check until their certificate is
    recorded from a verified copy.

    A metadata list (genuine v3.1 key rotation, e.g. yahoo-transit:
    old Yahoo Japan key for API 24-32 plus new LY Corporation key for
    API 33+) is returned as a tuple; verification then requires the
    module's signer set to equal that set exactly -- neither a subset
    nor a superset passes.

    Population status (recounted 2026-12-11, HQ #8 -- always state
    the denominator): 22 of 25 app-metadata files carry a pin
    (unpinned: adguard, audio-editor, countdown-widget); that is
    21 of 79 provider-configured apps (58 unpinned; claude is pinned
    but has no provider config), 22 of 81 distinct patch-list apps
    (59 unpinned), and 25 of 90 build legs (65 unpinned). The pinned
    certificates were confirmed by two independent download routes
    (see fix-3E report): aliexpress, bitwarden, camscanner,
    castplugin-musicolet, chatgpt, claude, discord,
    ffmpeg-media-encoder, file-manager, inshot, lightroom, poweramp,
    proton-vpn, slack, smartnews, tasker, timetree, viber,
    video-to-mp3, yahoo-transit, yuucho-ninsho, yuucho-tsucho.
    All other apps remain unpinned pending two-route verification;
    until pinned they must at least carry a valid, uniform signer
    set at the acquisition gates (apk_identity.verify_signer_present).
    """
    cert = load_app_metadata(app_name).get("signing_cert_sha256")
    if isinstance(cert, str) and cert.strip():
        return _normalize_cert_sha256(cert)
    if isinstance(cert, list):
        values = tuple(
            _normalize_cert_sha256(value)
            for value in cert
            if isinstance(value, str) and value.strip()
        )
        return values or None
    return None


def require_japanese(app_name: str) -> bool:
    """Return whether downloads for this app must carry Japanese resources.

    This is the single policy source for the Japanese-resources gate:
    provider downloads and the central ``run_build`` gate both consume
    it, so an app is judged identically on every acquisition path.
    Defaults to ``True``; an app whose genuine releases legitimately
    lack Japanese resources opts out with ``"require_japanese": false``
    in its metadata.
    """
    return bool(load_app_metadata(app_name).get("require_japanese", True))


def required_apk_entries(app_name: str) -> tuple[str, ...]:
    """Return app-specific archive entries required by the patch bundle."""
    values = load_app_metadata(app_name).get("required_apk_entries", [])
    if not isinstance(values, list) or not all(
        isinstance(value, str) and value.strip() for value in values
    ):
        raise ValueError(f"invalid required_apk_entries for {app_name}")
    return tuple(value.strip() for value in values)


def load_config(
    app_name: str,
    provider: str,
    *,
    allow_synthetic: bool = True,
) -> dict | None:
    """Load one provider config or derive a package-only fallback."""
    config_path = Path("apps") / provider / f"{app_name}.json"
    if config_path.is_file():
        try:
            config = json.loads(config_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as error:
            raise ValueError(f"invalid provider config {config_path}: {error}") from error
        if not isinstance(config, dict):
            raise ValueError(f"provider config must be an object: {config_path}")
        if not config.get("package"):
            raise ValueError(f"provider config has no package ID: {config_path}")
        return config

    if not allow_synthetic or provider not in AUTO_CONFIG_PROVIDERS:
        return None
    package = configured_package(app_name)
    if not package:
        return None
    logging.info(
        "🛟 %s: derived fallback config for %s from package %s",
        provider,
        app_name,
        package,
    )
    return {
        "name": app_name.replace("_", "-"),
        "package": package,
        "version": "",
    }


def configured_package(app_name: str) -> str | None:
    """Return one consistently configured package ID for an app."""
    found: list[tuple[str, str]] = []
    metadata = load_app_metadata(app_name)
    if metadata:
        found.append(("metadata", str(metadata["package"])))

    provider_order = (
        *CONFIG_SOURCE_PRIORITY,
        *(provider for provider in MODULES if provider not in CONFIG_SOURCE_PRIORITY),
    )
    for provider in provider_order:
        config_path = Path("apps") / provider / f"{app_name}.json"
        if not config_path.is_file():
            continue
        try:
            config = json.loads(config_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        package = config.get("package") if isinstance(config, dict) else None
        if package:
            found.append((provider, str(package)))

    packages = {package for _, package in found}
    if len(packages) > 1:
        details = ", ".join(f"{provider}={package}" for provider, package in found)
        raise ValueError(f"conflicting package IDs for {app_name}: {details}")
    return found[0][1] if found else None


def identity_resolution_order(app_name: str | None = None) -> tuple[str, ...]:
    """Return every live identity resolver once, in deterministic order.

    Dedicated package-addressed metadata providers are tried first. Any future
    provider can opt in by exposing ``resolve_candidate_identities`` and will
    automatically participate without a second registry update.

    Providers excluded for ``app_name`` in the app metadata are skipped:
    an exclusion records that the provider has no usable listing for the
    app, and identity resolution would otherwise keep walking the dead
    route (slug lookups, paged history sweeps) on every build even though
    the download chain already honours the exclusion.
    """
    excluded = excluded_providers(app_name) if app_name else ()
    ordered = (*IDENTITY_RESOLUTION_PRIORITY, *MODULES)
    return tuple(
        provider
        for index, provider in enumerate(ordered)
        if provider in MODULES
        and provider not in excluded
        and provider not in ordered[:index]
        and callable(getattr(MODULES[provider], "resolve_candidate_identities", None))
    )


def resolve_patch_candidates(
    app_name: str,
    package: str,
    candidates: list[VersionCandidate],
) -> list[VersionCandidate]:
    """Resolve live Android identities without changing patch compatibility.

    Patch CLI output is authoritative for compatibility. Provider metadata is
    allowed only to verify/enrich an already-compatible release identity. A
    provider result that does not match the patch candidate is discarded rather
    than substituted.
    """
    resolved = list(candidates)
    if not package or not resolved:
        return resolved

    # Track which slots received a versionCode from live provider metadata.
    # VersionCandidate.raw deliberately preserves the patch CLI line for audit
    # and matching semantics, so it cannot by itself identify code provenance.
    live_verified = [False] * len(resolved)
    code_sources: list[str | None] = [None] * len(resolved)

    for provider in identity_resolution_order(app_name):
        module = MODULES.get(provider)
        resolver = getattr(module, "resolve_candidate_identities", None) if module else None
        if resolver is None:
            continue
        try:
            proposed = resolver(package, resolved)
        except Exception as error:
            logging.warning(
                "Patch identity lookup via %s failed for %s: %s",
                provider,
                app_name,
                error,
            )
            continue
        if not isinstance(proposed, list) or len(proposed) != len(resolved):
            logging.warning(
                "Ignoring malformed patch identity result from %s for %s",
                provider,
                app_name,
            )
            continue

        accepted: list[VersionCandidate] = []
        for index, (requested, candidate) in enumerate(zip(resolved, proposed)):
            if not isinstance(candidate, VersionCandidate):
                accepted.append(requested)
                continue
            if requested.matches(candidate.name, candidate.code):
                if candidate.code and candidate is not requested:
                    if (
                        requested.code
                        and code_sources[index]
                        and candidate.code != requested.code
                    ):
                        # Two live sources disagree on the code for the
                        # same release (e.g. sibling phone/TV builds). The
                        # later source in identity order wins below, but
                        # the disagreement must stay visible; aapt on the
                        # downloaded APK is the final ground truth.
                        logging.warning(
                            "⚠️  versionCode disagreement for %s %s: %s "
                            "reports %s, %s reports %s; using %s by "
                            "identity resolution order",
                            package,
                            requested.name,
                            code_sources[index],
                            requested.code,
                            provider,
                            candidate.code,
                            provider,
                        )
                    live_verified[index] = True
                    code_sources[index] = provider
                accepted.append(
                    VersionCandidate(
                        name=candidate.name,
                        code=candidate.code,
                        alternate_codes=candidate.alternate_codes,
                        # A versionCode confirmed by live provider metadata
                        # is an exact manifest identity, so drop the patch
                        # CLI ``raw`` relaxation for it: downstream identity
                        # validation must compare versionCode as well as
                        # versionName. Keeping ``raw`` here let a same-name
                        # sibling build (e.g. a TV variant carrying the next
                        # versionCode) pass on the name alone and fail only
                        # in the patch step.
                        raw=None if live_verified[index] else requested.raw,
                    )
                )
            else:
                logging.warning(
                    "Ignoring %s identity %s for patch-required %s",
                    provider,
                    candidate.describe(),
                    requested.describe(),
                )
                accepted.append(requested)
        resolved = accepted

        # A raw patch CLI code is not evidence that Android versionCode has been
        # resolved. Keep trying later resolvers until every raw identity has
        # either been verified live or is an explicit/non-raw identity.
        if all(
            candidate.code and (candidate.raw is None or live_verified[index])
            for index, candidate in enumerate(resolved)
        ):
            break

    return resolved


def validate_all_configs() -> list[str]:
    """Return human-readable configuration errors without touching the network.

    RC-B B-04: this is the canonical implementation of the shared config
    checks (metadata loadability, package consistency, version_code pin
    rule). The production CI gate is ``scripts/validate_repository.py``,
    a port that additionally carries repository-only checks (unknown keys,
    dead sources, docs). Keep the shared checks semantically identical in
    both places; a fix here that is not ported (or vice versa) reopens the
    divergence this note documents.
    """
    errors: list[str] = []
    app_packages: dict[str, set[str]] = {}

    if APP_METADATA_DIR.is_dir():
        for metadata_path in sorted(APP_METADATA_DIR.glob("*.json")):
            app_name = metadata_path.stem
            try:
                metadata = load_app_metadata(app_name)
            except ValueError as error:
                errors.append(str(error))
                continue
            app_packages.setdefault(app_name, set()).add(str(metadata["package"]))

    for provider_dir in sorted(Path("apps").iterdir()):
        if not provider_dir.is_dir():
            continue
        provider = provider_dir.name
        if provider not in MODULES:
            errors.append(f"unknown provider directory: {provider_dir}")
            continue
        for config_path in sorted(provider_dir.glob("*.json")):
            app_name = config_path.stem
            try:
                config = load_config(
                    app_name,
                    provider,
                    allow_synthetic=False,
                )
            except ValueError as error:
                errors.append(str(error))
                continue
            if "version_code" in config and not str(
                config.get("version") or ""
            ).strip():
                # A versionCode pin is only meaningful as an exact identity
                # for one pinned versionName (e.g. phone vs TV builds that
                # share a versionName). A code on its own would silently go
                # stale, so it must accompany an exact version pin; the code
                # for every unpinned config is resolved from live metadata.
                errors.append(
                    f"{config_path}: version_code must accompany an exact "
                    "version pin in the same config"
                )
            package = str(config["package"])
            app_packages.setdefault(app_name, set()).add(package)

    for app_name, packages in sorted(app_packages.items()):
        if len(packages) > 1:
            errors.append(
                f"conflicting package IDs for {app_name}: "
                + ", ".join(sorted(packages))
            )
    return errors


def _primary_providers(app_name: str) -> tuple[list[str], list[str]]:
    """(primary, exclusive) providers from per-provider app configs."""
    primary: list[str] = []
    exclusive: list[str] = []
    for provider in MODULES:
        config_path = Path("apps") / provider / f"{app_name}.json"
        if not config_path.is_file():
            continue
        try:
            config = json.loads(config_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as error:
            logging.warning(
                "Could not inspect provider priority in %s: %s",
                config_path,
                error,
            )
            continue
        if isinstance(config, dict) and config.get(PRIMARY_PROVIDER_KEY) is True:
            primary.append(provider)
            if config.get("exclusive") is True:
                exclusive.append(provider)
    return primary, exclusive


def _health_stats(app_name: str, health_state: dict | None) -> dict[str, dict]:
    """Per-(app, provider) outcome counters for ordering decisions."""
    if health_state is None:
        try:
            from src import provider_breaker

            health_state = provider_breaker.current_state()
        except Exception as error:
            # Ordering history unreadable: ordering falls back to the
            # default chain. That fallback must be visible, not silent
            # (this silent {} was the closest sibling of the
            # 2026-12-10 download incident).
            logging.warning(
                "providers: could not load provider health state for %s: %s; using default order",
                app_name, error,
            )
            return {}
    try:
        from src import provider_breaker

        return provider_breaker.app_provider_stats(health_state, app_name)
    except Exception as error:
        logging.warning(
            "providers: could not compute provider health stats for %s: %s; using default order",
            app_name, error,
        )
        return {}


def _demonstrated_failure(stats: dict) -> bool:
    """True when history *proves* a provider fails for this app.

    Requires repeated failures and not a single success; gate
    rejections (``gate_rejections``) are our own verdicts and are
    deliberately not read here, so they can never demote (FB-08).
    """
    return (
        int(stats.get("failures", 0) or 0) >= DEMOTION_MIN_FAILURES
        and int(stats.get("successes", 0) or 0) == 0
    )


def provider_order(
    app_name: str, *, health_state: dict | None = None
) -> tuple[str, ...]:
    """Return the app's full provider chain order (HQ-PORD).

    Shape (さき 2026-12-10 15:29-15:31): Google Play first by
    default, then APKMirror/GitHub/F-Droid ordered by this app's
    recorded outcome history, then every other provider as fallback
    -- nothing is banned by ordering.  Resolution precedence:

    1. ``provider_order`` in the app metadata wins over history
       (listed providers first, in listed order; unlisted providers
       keep their default relative order behind them).
    2. Otherwise per-(app, provider) history from the provider-
       health state orders the preferred trio by successes, and a
       provider with a *demonstrated* failure (repeated failures,
       zero successes) is demoted behind its group -- for Google
       Play that is the ONLY way it leaves the head of the chain.
    3. No history and no override: :data:`DEFAULT_PROVIDER_ORDER`.

    ``excluded_providers`` and ``google_play_enabled: false`` still
    remove routes entirely (pre-existing metadata mechanisms, not
    ordering).  A config-level ``"primary": true`` provider is
    promoted to the head of the module providers (behind Play).
    """
    metadata = load_app_metadata(app_name)
    stats = _health_stats(app_name, health_state)

    override = metadata.get("provider_order") or []
    if override:
        ordered = list(dict.fromkeys([*override, *DEFAULT_PROVIDER_ORDER]))
    else:
        preferred = [p for p in PREFERRED_PROVIDERS]
        fallback = [p for p in DEFAULT_PROVIDER_ORDER if p not in PREFERRED_PROVIDERS]

        def history_key(provider: str) -> tuple[int, int, int]:
            entry = stats.get(provider, {})
            return (
                1 if _demonstrated_failure(entry) else 0,
                -int(entry.get("successes", 0) or 0),
                int(entry.get("failures", 0) or 0),
            )

        # Stable sort: ties keep the default relative order.  Play is
        # pinned to the head unless its own history demotes it.
        play = GOOGLE_PLAY_PROVIDER
        trio = [p for p in preferred if p != play]
        trio.sort(key=history_key)
        fallback.sort(key=history_key)
        if _demonstrated_failure(stats.get(play, {})):
            ordered = [*trio, play, *fallback]
        else:
            ordered = [play, *trio, *fallback]

    primary, _exclusive = _primary_providers(app_name)
    for provider in reversed(primary):
        if provider in ordered and provider != GOOGLE_PLAY_PROVIDER:
            ordered.remove(provider)
            anchor = 1 if ordered and ordered[0] == GOOGLE_PLAY_PROVIDER else 0
            ordered.insert(anchor, provider)

    excluded = excluded_providers(app_name)
    if excluded:
        ordered = [p for p in ordered if p not in excluded]
    if not google_play_enabled(app_name):
        ordered = [p for p in ordered if p != GOOGLE_PLAY_PROVIDER]
    return tuple(ordered)


def download_priority(app_name: str) -> tuple[str, ...]:
    """Return the configured module-provider download order for an app.

    This is :func:`provider_order` restricted to real MODULES
    providers (Google Play has its own download path). A provider is
    moved ahead of the others only when that app's provider config
    explicitly opts in with ``"primary": true``, or when the per-app
    ordering (history / metadata override) places it ahead. An
    ``"exclusive": true`` primary keeps its legacy meaning: it is
    the app's only module route.
    """
    _primary, exclusive = _primary_providers(app_name)
    if exclusive:
        ordered_result = tuple(dict.fromkeys(exclusive))
        excluded = excluded_providers(app_name)
        if excluded:
            ordered_result = tuple(
                provider for provider in ordered_result if provider not in excluded
            )
        return ordered_result
    return tuple(
        provider
        for provider in provider_order(app_name)
        if provider in MODULES
    )


def referer(provider: str, app_name: str, config: dict) -> str | None:
    """Return the provider-specific Referer required by download endpoints."""
    if provider == "apkmirror":
        return "https://www.apkmirror.com/"
    if provider == "softonic":
        slug = config.get("name", app_name)
        return f"https://{slug}.en.softonic.com/android"
    if provider == "apkcombo":
        return "https://apkcombo.com/"
    return None


def source_details(provider: str, config: dict | None = None) -> tuple[str, str]:
    """Return a release-note label and URL for the concrete APK source."""
    config = config or {}
    if provider == "github" and config.get("user") and config.get("repo"):
        repository = f"{config['user']}/{config['repo']}"
        return (
            f"GitHub ({repository})",
            f"https://github.com/{repository}/releases",
        )
    return DETAILS.get(provider, (provider, ""))
