"""Structural validation for APKs after split merging and patching."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
import fnmatch
import io
import json
import logging
import os
import re
import zipfile
from pathlib import Path


class ApkValidationError(ValueError):
    """Raised when an APK cannot be safely passed to or from the patcher.

    Carries a structured ``code`` (W2-65) like ApkIdentityError.
    """

    def __init__(self, message: str, *, code: str = "APK_VALIDATION_FAILED") -> None:
        super().__init__(message)
        self.code = code


class AbiMismatchError(ApkValidationError):
    """The APK is structurally sound but lacks the requested ABI's libs.

    W1-26: this is an *availability* failure, not a corruption failure --
    another provider or the universal build may carry the ABI, so
    callers classify it separately (APK_ABI_UNAVAILABLE) and the
    universal retry is allowed to fire. Plain
    :class:`ApkValidationError` stays reserved for structural problems
    where retrying the same bytes elsewhere is pointless.
    """

    def __init__(self, message: str, *, code: str = "APK_ABI_UNAVAILABLE") -> None:
        super().__init__(message, code=code)


def abi_satisfied(abis: set[str] | frozenset, expected_abi: str | None) -> bool:
    """Whether ``abis`` satisfies an ABI requirement.

    Mirrors the library filter (``_strip_libs`` in ``src/__main__.py``),
    which keeps ``lib/armeabi/`` when targeting ``armeabi-v7a``: legacy
    ``armeabi`` libraries satisfy an ``armeabi-v7a`` requirement. An
    unset/``universal`` requirement, or an APK with no native libraries
    at all, always passes.
    """
    if not expected_abi or expected_abi == "universal" or not abis:
        return True
    if expected_abi in abis:
        return True
    return expected_abi == "armeabi-v7a" and "armeabi" in abis


_ABI_PATH_RE = re.compile(r"^lib/([^/]+)/")
_DEX_RE = re.compile(r"classes\d*\.dex$")

#: The only architecture values configuration may name. Runtime loaders
#: validate against this set at load time so a typo (``arm64_v8a``) fails
#: fast with a configuration error instead of rejecting every APK at the
#: ABI gate or silently no-oping the library filter.
KNOWN_ARCHES = frozenset({"universal", "arm64-v8a", "armeabi-v7a"})


def require_known_arch(arch: str) -> str:
    """Return ``arch`` or raise when it is outside :data:`KNOWN_ARCHES`."""
    if arch not in KNOWN_ARCHES:
        raise ApkValidationError(
            f"unknown architecture {arch!r}; expected one of "
            f"{', '.join(sorted(KNOWN_ARCHES))}"
        )
    return arch
_BRANDED_SOURCES = {"revanced-anddea"}
_BRANDED_APPS = {
    "youtube": "patch-assets/anddea/youtube/xisr_evergreen",
    "youtube-music": "patch-assets/anddea/youtube-music/xisr_yellow",
}


def validate_required_entries(path: Path, patterns: tuple[str, ...]) -> None:
    """Require patch-critical files in an APK or one of its split APKs."""
    if not patterns:
        return
    found: set[str] = set()
    try:
        with zipfile.ZipFile(path) as archive:
            names = [name.replace("\\", "/").lstrip("/") for name in archive.namelist()]
            for pattern in patterns:
                if any(fnmatch.fnmatchcase(name, pattern) for name in names):
                    found.add(pattern)
            for name in names:
                if len(found) == len(patterns) or not name.lower().endswith(".apk"):
                    continue
                with archive.open(name) as nested_file:
                    with zipfile.ZipFile(io.BytesIO(nested_file.read())) as nested:
                        nested_names = [
                            item.replace("\\", "/").lstrip("/")
                            for item in nested.namelist()
                        ]
                    for pattern in patterns:
                        if any(fnmatch.fnmatchcase(item, pattern) for item in nested_names):
                            found.add(pattern)
    except (OSError, zipfile.BadZipFile) as error:
        raise ApkValidationError(f"could not inspect required APK entries: {path}") from error
    missing = [pattern for pattern in patterns if pattern not in found]
    if missing:
        raise ApkValidationError(
            f"APK is incomplete for patching; missing required entry: {', '.join(missing)}"
        )


def _is_patched_artifact(path: Path) -> bool:
    """Return True only for post-patch APKs, not the unmodified build input."""
    name = path.name.lower()
    return "-patch-v" in name or "-revanced-anddea-v" in name


def _validate_anddea_custom_icon(path: Path) -> None:
    """Prove that the configured Anddea icon assets survived patching/signing.

    The patch CLI can report ``Applied: Custom branding ...`` even when an
    option is ignored or an asset lookup falls back. Checking the actual output
    bytes closes that gap: both adaptive foreground and background PNGs from
    the vendored icon set must be present in the resulting APK.
    """
    app_name = os.getenv("APP_NAME", "").strip()
    source = os.getenv("SOURCE", "").strip()
    asset_root = _BRANDED_APPS.get(app_name)
    if source not in _BRANDED_SOURCES or not asset_root or not _is_patched_artifact(path):
        # RC-C C-A15: this proof used to be skipped silently when the
        # APP_NAME/SOURCE env was unset or mismatched. Log the skip when a
        # patched artifact is involved so a missing proof is diagnosable.
        if _is_patched_artifact(path):
            logging.warning(
                "Anddea custom icon proof skipped for %s "
                "(APP_NAME=%r, SOURCE=%r)",
                path,
                app_name,
                source,
            )
        return

    root = Path(asset_root)
    if not root.is_dir():
        raise ApkValidationError(
            f"Anddea custom icon asset directory is missing: {root}"
        )

    expected: dict[str, set[str]] = {"foreground": set(), "background": set()}
    for density_dir in root.glob("mipmap-*"):
        if not density_dir.is_dir():
            continue
        for kind in expected:
            filename = f"morphe_adaptive_{kind}_custom.png"
            candidate = density_dir / filename
            if candidate.is_file():
                expected[kind].add(
                    hashlib.sha256(candidate.read_bytes()).hexdigest()
                )

    if not expected["foreground"] or not expected["background"]:
        raise ApkValidationError(
            f"Anddea custom icon asset set is incomplete for {app_name}: {root}"
        )

    actual_hashes: set[str] = set()
    try:
        with zipfile.ZipFile(path) as archive:
            for name in archive.namelist():
                if not name.lower().endswith(".png"):
                    continue
                try:
                    with archive.open(name) as handle:
                        digest = hashlib.sha256(handle.read()).hexdigest()
                except OSError:
                    continue
                actual_hashes.add(digest)
    except (OSError, zipfile.BadZipFile) as error:
        raise ApkValidationError(
            f"could not inspect patched APK icon resources: {path}"
        ) from error

    missing = [
        kind
        for kind, hashes in expected.items()
        if not hashes.intersection(actual_hashes)
    ]
    if missing:
        raise ApkValidationError(
            "Anddea custom icon assets are missing from the patched APK: "
            + ", ".join(missing)
            + f" (app={app_name}, source={source})"
        )


def apk_abis(path: Path) -> set[str]:
    """Return the native ABIs in an APK or in a split bundle's modules.

    Split bundles (.xapk/.apkm/.apks) carry native libraries inside their
    nested APK modules, so the ABI set of the merged patch input is the
    union over the container itself and every nested module.
    """
    abis: set[str] = set()
    try:
        with zipfile.ZipFile(path) as archive:
            names = [
                name.replace("\\", "/").lstrip("/") for name in archive.namelist()
            ]
            for name in names:
                if match := _ABI_PATH_RE.match(name):
                    abis.add(match.group(1))
            for name in names:
                if not name.lower().endswith(".apk"):
                    continue
                with archive.open(name) as nested_file:
                    with zipfile.ZipFile(io.BytesIO(nested_file.read())) as nested:
                        for nested_name in nested.namelist():
                            normalized = nested_name.replace("\\", "/").lstrip("/")
                            if match := _ABI_PATH_RE.match(normalized):
                                abis.add(match.group(1))
    except (OSError, zipfile.BadZipFile) as error:
        raise ApkValidationError(
            f"could not inspect native ABIs in APK: {path} ({error})"
        ) from error
    return abis


def validate_required_abi(path: Path, expected_abi: str | None) -> set[str]:
    """Require a patch input to carry native libraries for ``expected_abi``.

    This is the pre-patch gate for merged inputs and split bundles, whose
    ABI coverage ``validate_apk`` cannot see from the container alone. It
    mirrors ``validate_apk``'s ABI rule: an unset or ``universal``
    requirement passes, and so does an input with no native libraries at
    all. An input whose native libraries cover only other ABIs is rejected
    so the caller can discard it and fall back to the next provider.
    """
    abis = apk_abis(path)
    if not abi_satisfied(abis, expected_abi):
        raise AbiMismatchError(
            f"APK has no native libraries for requested ABI {expected_abi}; "
            f"found: {', '.join(sorted(abis))}"
        )
    return abis


def validate_apk(
    path: Path,
    expected_abi: str | None = None,
    *,
    validate_app_requirements: bool = True,
) -> set[str]:
    """Validate core APK entries and return native ABIs present in the ZIP."""
    try:
        with zipfile.ZipFile(path) as archive:
            if archive.testzip() is not None:
                raise ApkValidationError(f"APK contains a corrupt ZIP entry: {path}")
            names = {
                name.replace("\\", "/").lstrip("/")
                for name in archive.namelist()
            }
    except (OSError, zipfile.BadZipFile) as error:
        raise ApkValidationError(f"APK is not a readable ZIP archive: {path}") from error

    if "AndroidManifest.xml" not in names:
        raise ApkValidationError(f"APK has no AndroidManifest.xml: {path}")
    if not any(
        name == "classes.dex" or re.fullmatch(r"classes\d+\.dex", name)
        for name in names
    ):
        raise ApkValidationError(f"APK has no DEX files: {path}")

    abis = {
        match.group(1)
        for name in names
        if (match := _ABI_PATH_RE.match(name))
    }
    if not abi_satisfied(abis, expected_abi):
        raise AbiMismatchError(
            f"APK has no native libraries for requested ABI {expected_abi}; "
            f"found: {', '.join(sorted(abis))}"
        )

    _validate_anddea_custom_icon(path)
    app_name = os.getenv("APP_NAME", "").strip()
    if app_name and validate_app_requirements:
        from src import providers

        validate_required_entries(path, providers.required_apk_entries(app_name))
    return abis


@dataclass(frozen=True)
class EntryProfile:
    """Patch-critical content fingerprint of an APK or split container.

    ``validate_apk`` proves an output is *an* APK; it cannot prove it is
    *the same app* as the input. Merging or patching can silently drop a
    DEX file, ``resources.arsc``, or the entire native-ABI split and the
    result still passes every structural check, installs, and only fails
    at runtime. The profile captures exactly those loss modes so callers
    can compare input and output.
    """

    dex_count: int
    has_resources: bool
    abis: frozenset


def _entry_names(path: Path) -> list[str]:
    """All entry names in ``path``, unioned over nested APK modules."""
    names: list[str] = []
    try:
        with zipfile.ZipFile(path) as archive:
            top = [
                name.replace("\\", "/").lstrip("/")
                for name in archive.namelist()
            ]
            names.extend(top)
            for name in top:
                if not name.lower().endswith(".apk"):
                    continue
                with archive.open(name) as nested_file:
                    with zipfile.ZipFile(io.BytesIO(nested_file.read())) as nested:
                        names.extend(
                            item.replace("\\", "/").lstrip("/")
                            for item in nested.namelist()
                        )
    except (OSError, zipfile.BadZipFile) as error:
        raise ApkValidationError(f"could not inspect APK entries: {path}") from error
    return names


def entry_profile(path: Path) -> EntryProfile:
    """Fingerprint the patch-critical entries of an APK or container."""
    names = _entry_names(path)
    return EntryProfile(
        dex_count=sum(1 for name in names if _DEX_RE.search(name)),
        has_resources=any(name == "resources.arsc" for name in names),
        abis=frozenset(
            match.group(1)
            for name in names
            if (match := _ABI_PATH_RE.match(name))
        ),
    )


def validate_entries_preserved(
    baseline: EntryProfile,
    path: Path,
    expected_abi: str | None = None,
) -> EntryProfile:
    """Fail when ``path`` lost patch-critical content versus ``baseline``.

    Additions are fine (patching legitimately adds entries); losses are
    not: fewer DEX files than the input, a vanished ``resources.arsc``,
    or -- for a specific target ABI -- an input that carried that ABI's
    native libraries producing an output with none of them.
    """
    profile = entry_profile(path)
    losses: list[str] = []
    if profile.dex_count < baseline.dex_count:
        losses.append(
            f"DEX files dropped: input had {baseline.dex_count}, output has {profile.dex_count}"
        )
    if baseline.has_resources and not profile.has_resources:
        losses.append("resources.arsc present in input is missing from output")
    # An output that lost the ABI entirely is a loss even though
    # ``abi_satisfied`` passes empty ABI sets (that rule is for
    # requirement checks on standalone APKs, not for preservation);
    # an output retaining only legacy armeabi libs satisfies an
    # armeabi-v7a baseline, mirroring ``_strip_libs``.
    # Audit D6: the baseline side must use the same equivalence --
    # a baseline carrying only legacy ``armeabi`` satisfies an
    # ``armeabi-v7a`` expectation, so losing every native library IS
    # a loss for it too; the old literal membership test exempted
    # exactly those baselines.
    abi_loss = bool(
        expected_abi
        and expected_abi != "universal"
        and baseline.abis
        and abi_satisfied(baseline.abis, expected_abi)
        and not (profile.abis and abi_satisfied(profile.abis, expected_abi))
    )
    if abi_loss:
        losses.append(
            f"native libraries for {expected_abi} present in input are missing from output"
        )
    if losses:
        message = f"APK content regression in {path}: " + "; ".join(losses)
        if abi_loss and len(losses) == 1:
            # A pure ABI loss is an availability failure (W1-26).
            raise AbiMismatchError(message)
        raise ApkValidationError(message)
    return profile


def assert_valid_apk_archive(path: Path, expected_abi: str | None = None) -> None:
    """Assert that ``path`` is a structurally valid APK archive.

    This small assertion-style wrapper is used by download/normalization code
    that only needs success-or-exception semantics. Keeping it here ensures all
    callers share the same manifest/DEX/ZIP checks instead of maintaining a
    second, weaker archive validator.
    """
    validate_apk(path, expected_abi=expected_abi)
