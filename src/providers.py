"""Central registry for APK download providers.

Provider order, display metadata, module bindings, and provider-specific
request settings live here so adding or reordering a provider is a one-file
change.
"""

from __future__ import annotations

import json
import logging
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import ModuleType

from src import apkcombo, apkmirror_latest, apkpure, aptoide, github, softonic
from src import androidapksfree_resolver, fdroid_resolver
from src import uptodown_exact as uptodown
from src import versioning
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
#: A demoted provider is probed again once its last counted failure
#: is this old, or once another app succeeds on it after that
#: failure (PDCA P-04).  Without a probe, demotion was self-sealing:
#: the provider is only tried after the module chain fails, so a
#: working chain meant it was never tried -- and never un-demoted.
DEMOTION_PROBE_AFTER = timedelta(days=7)
#: History thinner than this many counted outcomes does not reorder
#: providers (PDCA P-56): one or two records are not a basis for
#: ordering.  A demonstrated failure still demotes regardless.
MIN_HISTORY_SAMPLE = 2

# Prefer package-addressed machine-readable metadata for patch identity
# enrichment. More resolvers can opt in by exposing resolve_candidate_identities.
IDENTITY_RESOLUTION_PRIORITY = (
    "fdroid",
    "apkpure",
    "uptodown",
    "androidapksfree",
)

# Providers whose listing describes a *different distribution* of the
# same release (F-Droid rebuilds are re-signed and routinely carry a
# different versionCode for the same versionName; AndroidAPKsFree
# mirrors that class of listing). A versionCode learned only from
# one of these must never be fixed as the release identity on its
# own (PDCA P-54): the genuine Play/mirror APK would then be
# rejected by the strict identity gate as a version mismatch, with
# the rejection recorded as an identity verdict rather than a
# provider failure. Such a code needs corroboration -- agreement
# from a same-distribution provider, or from a second
# different-distribution provider -- before it counts as verified.
DIFFERENT_DISTRIBUTION_PROVIDERS = frozenset({"fdroid", "androidapksfree"})

PRIMARY_PROVIDER_KEY = "primary"
# Resolve the metadata directory from this module's location (the
# repository root is src/'s parent), not from the process CWD
# (audit B observation): CI steps and ad-hoc tooling invoke the
# download code from varying working directories, and a CWD-relative
# path silently read a different -- or empty -- metadata set there.
REPO_ROOT = Path(__file__).resolve().parent.parent
APP_METADATA_DIR = REPO_ROOT / "app-metadata"
#: Per-provider app configs, anchored to the repository root for the
#: same reason as APP_METADATA_DIR (PDCA P-86): a CWD-relative
#: ``apps/`` silently vanished outside the repository root, taking
#: primary promotion and Play demotion with it.
APPS_DIR = REPO_ROOT / "apps"
DEFAULT_SOURCE_POLICY = "provider-chain"
SOURCE_POLICIES = frozenset(
    {DEFAULT_SOURCE_POLICY, "google-play-first", "google-play-only"}
)

#: Download providers: every entry here is a real main-chain route
#: with ``get_download_link`` / ``get_latest_version``. F-Droid joined
#: as a real route in PDCA P-06 (さき 2026-12-15: apps published only
#: on F-Droid must be reachable by walking the declared order).
MODULES: dict[str, ModuleType] = {
    "github": github,
    "apkmirror": apkmirror_latest,
    "apkpure": apkpure,
    "uptodown": uptodown,
    "softonic": softonic,
    "aptoide": aptoide,
    "apkcombo": apkcombo,
    "fdroid": fdroid_resolver,
}

#: Identity-only resolvers: they enrich versionName -> versionCode
#: mappings but never serve APK bytes, so they must not appear in the
#: declared download order or the download chain (PDCA P-06).
#: AndroidAPKsFree stays here: its public pages expose release
#: headings (identity) but no machine-readable exact-version download
#: endpoint, and as an untrusted mirror it is not promoted to a
#: download route. Its declaration as a download provider is
#: withdrawn; identity resolution keeps using it.
IDENTITY_ONLY_MODULES: dict[str, ModuleType] = {
    "androidapksfree": androidapksfree_resolver,
}

#: The registries as imported.  ``identity_modules()`` compares the
#: live globals against these objects to tell a wholesale registry
#: replacement (the test seam) from the production registries.
_DEFAULT_MODULES = MODULES
_DEFAULT_IDENTITY_ONLY_MODULES = IDENTITY_ONLY_MODULES


def _identity_registry_view() -> dict[str, ModuleType]:
    """Compute the identity registry from the live download registry.

    Production: every download provider plus the identity-only
    resolvers.  When ``MODULES`` itself has been replaced wholesale,
    the replacement is authoritative on its own: leaking the real
    identity-only resolvers into a replaced registry would send
    identity lookups to live providers the replacement deliberately
    left out.  A replaced ``IDENTITY_ONLY_MODULES`` is always merged
    in, so replacing both registries composes.
    """
    if MODULES is _DEFAULT_MODULES:
        return {**MODULES, **IDENTITY_ONLY_MODULES}
    view = dict(MODULES)
    if IDENTITY_ONLY_MODULES is not _DEFAULT_IDENTITY_ONLY_MODULES:
        view.update(IDENTITY_ONLY_MODULES)
    return view


class _IdentityModules(dict):
    """Live view of the identity registry, as a plain ``dict``.

    A snapshot taken at import time (the previous shape) stopped
    following ``MODULES`` replacements, so identity resolution kept
    consulting the real providers -- and the real network -- after
    the download registry had been swapped out.  Refreshing the
    underlying storage from ``_identity_registry_view()`` on every
    read keeps direct readers (``providers.IDENTITY_MODULES.get``)
    in step with ``identity_modules()`` without a second registry
    to maintain.  Wholesale replacement of ``IDENTITY_MODULES``
    itself is honoured by ``identity_modules()``.
    """

    def _refresh(self) -> dict[str, ModuleType]:
        view = _identity_registry_view()
        if list(dict.items(self)) != list(view.items()):
            dict.clear(self)
            dict.update(self, view)
        return view

    def __iter__(self):  # type: ignore[override]
        return iter(self._refresh())

    def __len__(self) -> int:
        return len(self._refresh())

    def __contains__(self, key: object) -> bool:
        return key in self._refresh()

    def __getitem__(self, key: str) -> ModuleType:  # type: ignore[override]
        return self._refresh()[key]

    def get(self, key: str, default=None):  # type: ignore[override]
        return self._refresh().get(key, default)

    def keys(self):  # type: ignore[override]
        return self._refresh().keys()

    def items(self):  # type: ignore[override]
        return self._refresh().items()

    def values(self):  # type: ignore[override]
        return self._refresh().values()

    def copy(self) -> dict[str, ModuleType]:  # type: ignore[override]
        return dict(self._refresh())

    def __eq__(self, other: object) -> bool:
        self._refresh()
        return dict.__eq__(self, other)  # type: ignore[arg-type]

    def __repr__(self) -> str:
        return repr(self._refresh())


#: Every module identity resolution may consult (download providers
#: that expose the hook, plus the identity-only resolvers).  This is
#: a live view, not a snapshot: see ``_IdentityModules``.
IDENTITY_MODULES: dict[str, ModuleType] = _IdentityModules(
    {**MODULES, **IDENTITY_ONLY_MODULES}
)
_DEFAULT_IDENTITY_MODULES = IDENTITY_MODULES


def identity_modules() -> dict[str, ModuleType]:
    """Return the identity registry identity resolution must consult.

    Follows wholesale replacement of either registry: a replaced
    ``IDENTITY_MODULES`` is the explicit identity registry and wins
    as-is; otherwise the registry is derived live from ``MODULES``
    (plus ``IDENTITY_ONLY_MODULES`` in production), so swapping the
    download providers swaps identity resolution with them.
    """
    if IDENTITY_MODULES is not _DEFAULT_IDENTITY_MODULES:
        return dict(IDENTITY_MODULES)
    return _identity_registry_view()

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
# F-Droid is package-addressed through its index, so every app with a
# known package ID gets a real F-Droid attempt in declared order.
AUTO_CONFIG_PROVIDERS = frozenset(
    {"apkmirror", "apkpure", "aptoide", "apkcombo", "fdroid"}
)

# Search existing app configs in deterministic order when deriving a package ID.
CONFIG_SOURCE_PRIORITY = (
    "apkmirror",
    "apkpure",
    "uptodown",
    "aptoide",
    "github",
)


def _validate_cert_pin(cert: object, key: str, path: Path) -> None:
    """Validate one signer pin value from app metadata.

    A pin is one digest, or a list of digests for a genuine key
    rotation (APK Signature Scheme v3.1): the genuine file then
    carries every listed signer at once, and verification requires
    the module's signer set to equal that set exactly.
    """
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
            f"invalid {key} in {path}; expected a 64-digit hex "
            "SHA-256 or a list of distinct 64-digit hex SHA-256 digests"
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
    for cert_key in ("signing_cert_sha256", "fdroid_signing_cert_sha256"):
        _validate_cert_pin(metadata.get(cert_key), cert_key, path)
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
    known_identity_providers = identity_modules()
    unknown = [value for value in excluded if value not in known_identity_providers]
    if unknown:
        raise ValueError(
            f"unknown excluded_providers in {path}: {', '.join(unknown)}; "
            "expected provider names from "
            f"{', '.join(sorted(known_identity_providers))}"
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


def signing_cert_sha256(
    app_name: str, provider: str | None = None
) -> str | tuple[str, ...] | None:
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
    set at the acquisition gates (apk_identity.verify_signer_present)
    and are covered by the signer observation registry
    (signer-observations.json, PDCA P-05): the first observed signer
    per (app, provider) is recorded without stopping the build, a
    provider change alone is never a signer change (distributions
    legitimately differ, e.g. F-Droid rebuilds), and only a
    different signer from the same concrete provider holds the leg.
    A registry entry is never a pin: promotion to this metadata
    requires the signer to be confirmed by two independent routes.
    """
    # F-Droid rebuilds are signed with the F-Droid key, not the
    # developer key (reproducible builds are the exception, not the
    # rule), so the developer pin must never gate an F-Droid download
    # (PDCA P-06). An app may pin the F-Droid signer separately with
    # ``fdroid_signing_cert_sha256`` once it is confirmed by two
    # routes; until then the F-Droid route is gated by the uniform
    # signer-presence check plus the per-provider signer observation
    # registry, which records the F-Droid signer separately from the
    # developer signer and stops only on a same-provider change.
    key = (
        "fdroid_signing_cert_sha256"
        if provider in {"fdroid", "fdroid-archive"}
        else "signing_cert_sha256"
    )
    cert = load_app_metadata(app_name).get(key)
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
    config_path = APPS_DIR / provider / f"{app_name}.json"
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
        config_path = APPS_DIR / provider / f"{app_name}.json"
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


def provider_config_exists(app_name: str, provider: str) -> bool:
    """Whether a hand-maintained config exists for (app, provider)."""
    return (APPS_DIR / provider / f"{app_name}.json").is_file()


def is_attemptable_provider(app_name: str, provider: str) -> bool:
    """Whether the download chain can genuinely attempt this provider.

    A provider is attemptable only when its module can download at
    all (``get_download_link``; identity-only resolvers such as
    AndroidAPKsFree are not download routes) AND a config exists or
    one can be derived from the package ID
    (``AUTO_CONFIG_PROVIDERS``).  Anything else is a no-config skip:
    it must not enter the chain, because recording that skip as a
    failure fabricated phantom history (PDCA P-03).  F-Droid is a
    real download route since PDCA P-06: it exposes
    ``get_download_link`` and is package-addressed, so every app
    with a known package ID can genuinely attempt it.
    """
    module = MODULES.get(provider)
    if module is None or not callable(getattr(module, "get_download_link", None)):
        return False
    return provider_config_exists(app_name, provider) or (
        provider in AUTO_CONFIG_PROVIDERS
        and configured_package(app_name) is not None
    )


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
    modules = identity_modules()
    ordered = (*IDENTITY_RESOLUTION_PRIORITY, *modules)
    return tuple(
        provider
        for index, provider in enumerate(ordered)
        if provider in modules
        and provider not in excluded
        and provider not in ordered[:index]
        and callable(
            getattr(modules[provider], "resolve_candidate_identities", None)
        )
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
    # Every (provider, code) vote per slot, in consultation order.
    # A code from a different-distribution provider (P-54) is only a
    # provisional vote until corroborated; see
    # DIFFERENT_DISTRIBUTION_PROVIDERS.
    votes: list[list[tuple[str, str]]] = [[] for _ in resolved]
    originals = list(candidates)

    def adjudicate(index: int) -> tuple[str | None, bool]:
        """(code, verified) for one slot from its votes so far.

        A same-distribution vote decides (the latest one, preserving
        the historical later-source-wins rule for sibling builds).
        Different-distribution votes decide only when two of them
        agree. A lone different-distribution vote is provisional:
        returned for display in warnings but never verified, and
        dropped at the end if nothing corroborates it.
        """
        slot_votes = votes[index]
        same_distribution = [
            (provider, code)
            for provider, code in slot_votes
            if provider not in DIFFERENT_DISTRIBUTION_PROVIDERS
        ]
        if same_distribution:
            return same_distribution[-1][1], True
        agreeing: dict[str, list[str]] = {}
        for provider, code in slot_votes:
            agreeing.setdefault(code, []).append(provider)
        for code, providers_ in agreeing.items():
            if len(providers_) >= 2:
                return code, True
        if slot_votes:
            return slot_votes[-1][1], False
        return None, False

    modules = identity_modules()
    for provider in identity_resolution_order(app_name):
        module = modules.get(provider)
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
            # Match against the original patch identity, not the
            # running one: a provisional different-distribution code
            # already in ``requested`` must not make the corroborating
            # (or contradicting) same-distribution vote look like a
            # different release and get discarded (P-54).
            # The patch CLI's [versionCodes: ...] table is the
            # compatibility constraint: a provider vote outside the
            # asserted set is a same-name sibling the patches reject
            # (windy 51.5.0/5105001 vs compatible 5105000), however
            # authoritative the provider listing looks. Discard it
            # instead of letting it become the release identity and
            # evict the correct cached APK as poisoned.
            asserted_codes = versioning.cli_version_codes(originals[index].raw)
            if asserted_codes and candidate.code and candidate.code not in asserted_codes:
                logging.warning(
                    "Ignoring %s identity %s for patch-required %s: "
                    "versionCode outside the patch CLI compatible set %s",
                    provider,
                    candidate.describe(),
                    requested.describe(),
                    ", ".join(asserted_codes),
                )
                accepted.append(requested)
                continue
            if originals[index].matches(candidate.name, candidate.code) or (
                votes[index]
                and not originals[index].code
                and candidate.code
                and originals[index].name_matches(candidate.name)
            ):
                if candidate.code and candidate is not requested:
                    if all(
                        vote_provider != provider
                        for vote_provider, _ in votes[index]
                    ):
                        votes[index].append((provider, candidate.code))
                    code, verified = adjudicate(index)
                    if (
                        requested.code
                        and code_sources[index]
                        and code
                        and code != requested.code
                    ):
                        # Two live sources disagree on the code for the
                        # same release (e.g. sibling phone/TV builds, or
                        # a different-distribution rebuild). The
                        # adjudicated code wins below, but the
                        # disagreement must stay visible; aapt on the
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
                            code,
                        )
                    if verified:
                        live_verified[index] = True
                        code_sources[index] = provider
                        # The resolver may have remembered a
                        # provisional different-distribution code in
                        # the discovered-code registry; the verified
                        # code is the one downstream gates must see.
                        versioning.remember_version_code(
                            package, candidate.name, code or ""
                        )
                    accepted.append(
                        VersionCandidate(
                            name=candidate.name,
                            code=code,
                            alternate_codes=candidate.alternate_codes,
                            # A versionCode confirmed by live provider
                            # metadata is an exact manifest identity, so
                            # drop the patch CLI ``raw`` relaxation for
                            # it: downstream identity validation must
                            # compare versionCode as well as versionName.
                            # Keeping ``raw`` here let a same-name
                            # sibling build (e.g. a TV variant carrying
                            # the next versionCode) pass on the name
                            # alone and fail only in the patch step. A
                            # provisional (uncorroborated
                            # different-distribution) code keeps ``raw``
                            # and is dropped below if nothing
                            # corroborates it.
                            raw=None if live_verified[index] else requested.raw,
                        )
                    )
                else:
                    accepted.append(requested)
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
        # A provisional different-distribution code is not verified,
        # so consultation continues past it (P-54).
        if all(
            candidate.code and (candidate.raw is None or live_verified[index])
            for index, candidate in enumerate(resolved)
        ):
            break

    # Drop provisional codes that nothing corroborated: fixing a
    # lone different-distribution code as the release identity is
    # exactly the P-54 mis-fix. The slot returns to its original
    # patch-CLI identity so downstream code discovery (Play
    # metadata, the downloaded manifest) decides instead.
    for index, candidate in enumerate(resolved):
        if live_verified[index] or not votes[index]:
            continue
        code, verified = adjudicate(index)
        if verified or not code:
            continue
        if originals[index].code:
            continue
        logging.warning(
            "⚠️  versionCode %s for %s %s came only from "
            "different-distribution provider(s) %s and was not "
            "corroborated; not fixing it as the release identity",
            code,
            package,
            candidate.name,
            ", ".join(provider for provider, _ in votes[index]),
        )
        resolved[index] = originals[index]
        # The different-distribution resolver also remembered its
        # code in the discovered-code registry as a side effect;
        # leaving it there would re-fix the same code at the gate.
        # There is no public forget API in versioning yet, so remove
        # exactly the provisional entry.
        if versioning.discovered_version_code(package, candidate.name) == code:
            versioning._DISCOVERED_VERSION_CODES.pop(
                (package.strip(), candidate.name.strip()), None
            )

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

    for provider_dir in sorted(APPS_DIR.iterdir()) if APPS_DIR.is_dir() else []:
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
        config_path = APPS_DIR / provider / f"{app_name}.json"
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


def prune_phantom_health(state: dict | None = None) -> int:
    """Remove phantom failure history from the health state (P-03).

    A recorded failure for a provider that cannot be attempted for
    that app (no config, no auto-config route, or no downloader)
    was never a real attempt.  Returns how many records were
    removed.  Idempotent; safe to call at download start so the
    committed state self-heals on the next persist.
    """
    from src import provider_breaker

    target = state if state is not None else provider_breaker.current_state()
    return provider_breaker.prune_unattempted_outcomes(
        target,
        lambda app, provider: app is not None
        and provider in MODULES
        and not is_attemptable_provider(app, provider),
    )


def _counter(stats: dict, field: str) -> int:
    value = stats.get(field)
    if isinstance(value, bool) or not isinstance(value, int):
        return 0
    return max(0, value)


def _parse_moment(value: object) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _failure_run_count(stats: dict) -> int:
    """Distinct runs that produced counted failures (PDCA P-04).

    Repeated passes/candidates inside one run are one piece of
    evidence.  Entries recorded before run tracking existed have no
    ``failure_runs``; their raw failure count is the only evidence
    available and is used as-is.
    """
    runs = stats.get("failure_runs")
    if isinstance(runs, list) and runs:
        return len({run for run in runs if isinstance(run, str) and run})
    return _counter(stats, "failures")


def _probe_due(
    app_name: str,
    provider: str,
    stats: dict,
    health_state: dict | None,
    now: datetime,
) -> bool:
    """Whether a demoted provider earns one fresh attempt (P-04).

    Due when the last counted failure is at least
    ``DEMOTION_PROBE_AFTER`` old, or when another app has succeeded
    on the same provider since that failure (the route demonstrably
    works again).  The probe is a single attempt in the normal
    chain position: success un-demotes (successes > 0), failure
    refreshes ``last_failure_at`` and demotion resumes.
    """
    last_failure = _parse_moment(stats.get("last_failure_at")) or _parse_moment(
        stats.get("last_outcome_at")
    )
    if last_failure is None:
        return False
    if now - last_failure >= DEMOTION_PROBE_AFTER:
        return True
    if not isinstance(health_state, dict):
        return False
    apps = health_state.get("apps")
    if not isinstance(apps, dict):
        return False
    for other_app, app_entry in apps.items():
        if other_app == app_name or not isinstance(app_entry, dict):
            continue
        per_provider = app_entry.get("providers")
        if not isinstance(per_provider, dict):
            continue
        entry = per_provider.get(provider)
        if not isinstance(entry, dict):
            continue
        last_success = _parse_moment(entry.get("last_success_at"))
        if last_success is not None and last_success > last_failure:
            return True
    return False


def _demonstrated_failure(
    stats: dict,
    *,
    app_name: str = "",
    provider: str = "",
    health_state: dict | None = None,
    now: datetime | None = None,
) -> bool:
    """True when history *proves* a provider fails for this app.

    Requires failures in at least ``DEMOTION_MIN_FAILURES`` distinct
    runs and not a single success; gate rejections and
    infrastructure failures are deliberately not read here, so they
    can never demote (FB-08, PDCA P-04).  A provider whose probe is
    due is not demoted: it gets one fresh attempt first.
    """
    if _counter(stats, "successes") != 0:
        return False
    if _failure_run_count(stats) < DEMOTION_MIN_FAILURES:
        return False
    moment = now or datetime.now(timezone.utc)
    return not _probe_due(app_name, provider, stats, health_state, moment)


def provider_order(
    app_name: str,
    *,
    health_state: dict | None = None,
    now: datetime | None = None,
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
    if health_state is None:
        try:
            from src import provider_breaker

            health_state = provider_breaker.current_state()
        except Exception as error:
            logging.warning(
                "providers: could not load provider health state for %s: %s; using default order",
                app_name, error,
            )
            health_state = {}
    stats = _health_stats(app_name, health_state)
    moment = now or datetime.now(timezone.utc)

    def demoted(provider: str) -> bool:
        return _demonstrated_failure(
            stats.get(provider, {}),
            app_name=app_name,
            provider=provider,
            health_state=health_state,
            now=moment,
        )

    override = metadata.get("provider_order") or []
    if override:
        ordered = list(dict.fromkeys([*override, *DEFAULT_PROVIDER_ORDER]))
    else:
        preferred = [p for p in PREFERRED_PROVIDERS]
        fallback = [p for p in DEFAULT_PROVIDER_ORDER if p not in PREFERRED_PROVIDERS]

        def history_key(provider: str) -> tuple[int, int, int]:
            entry = stats.get(provider, {})
            if not isinstance(entry, dict):
                entry = {}
            successes = _counter(entry, "successes")
            failures = _counter(entry, "failures")
            if successes + failures < MIN_HISTORY_SAMPLE:
                # Too thin to reorder on (PDCA P-56); demotion is
                # judged separately on distinct failure runs.
                successes = failures = 0
            return (
                1 if demoted(provider) else 0,
                -successes,
                failures,
            )

        # Stable sort: ties keep the default relative order.  Play is
        # pinned to the head unless its own history demotes it.  A
        # demoted Play goes behind the WHOLE module chain, matching
        # the actual attempt order in scripts/download_apks.py
        # (modules first, then Play); the declared order and the
        # attempted order must not disagree (PDCA P-04).
        play = GOOGLE_PLAY_PROVIDER
        trio = [p for p in preferred if p != play]
        trio.sort(key=history_key)
        fallback.sort(key=history_key)
        # A demoted module provider goes behind every non-demoted
        # module provider, not merely behind its own group: when
        # the rest of the trio cannot be attempted for this app
        # (no config), group-local demotion would leave the proven
        # failure at the head of the actual chain.
        modules = [*trio, *fallback]
        modules = [p for p in modules if not demoted(p)] + [
            p for p in modules if demoted(p)
        ]
        if demoted(play):
            ordered = [*modules, play]
        else:
            ordered = [play, *modules]

    primary, _exclusive = _primary_providers(app_name)
    for provider in reversed(primary):
        # Primary promotion is a preference, not evidence: it does
        # not override a demonstrated failure for this app.
        if (
            provider in ordered
            and provider != GOOGLE_PLAY_PROVIDER
            and not demoted(provider)
        ):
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

    This is :func:`provider_order` restricted to module providers
    that can genuinely be attempted for this app (Google Play has
    its own download path; identity-only resolvers and providers
    with no config and no auto-config route are not download routes
    and never enter the chain -- PDCA P-03). A provider is moved
    ahead of the others only when that app's provider config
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
        return tuple(
            provider
            for provider in ordered_result
            if is_attemptable_provider(app_name, provider)
        )
    return tuple(
        provider
        for provider in provider_order(app_name)
        if provider in MODULES and is_attemptable_provider(app_name, provider)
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
