"""Read and validate package/version identity from APK inputs."""

from __future__ import annotations

from dataclasses import dataclass
import logging
import os
import re
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path

from src.apk_language import (
    JapaneseResourceStatus,
    contains_japanese,  # compatibility for existing integrations that patch this symbol
    inspect_japanese_resources,
)
from src.versioning import VersionCandidate


_PACKAGE_RE = re.compile(
    r"^package:\s+name='(?P<package>[^']+)'"
    r"\s+versionCode='(?P<code>[^']*)'"
    r"\s+versionName='(?P<name>[^']*)'",
    re.MULTILINE,
)


class ApkIdentityError(ValueError):
    """Raised when an APK identity cannot be read or does not match expectations."""


@dataclass(frozen=True)
class ApkIdentity:
    package_name: str
    version_name: str
    version_code: str | None
    japanese_resources: str = JapaneseResourceStatus.UNVERIFIED.value
    japanese_resources_detail: str = "not inspected"


def _build_tools_dirs() -> list[Path]:
    roots: list[Path] = []
    for env_name in ("ANDROID_HOME", "ANDROID_SDK_ROOT"):
        value = os.getenv(env_name)
        if value:
            roots.append(Path(value))
    roots.append(Path("/usr/local/lib/android/sdk"))

    directories: list[Path] = []
    for root in roots:
        build_tools = root / "build-tools"
        if build_tools.is_dir():
            directories.extend(sorted((path for path in build_tools.iterdir() if path.is_dir()), reverse=True))
    return directories


def find_aapt() -> str | None:
    """Locate aapt/aapt2 using PATH or the Android SDK installed on Actions."""
    for name in ("aapt", "aapt2"):
        found = shutil.which(name)
        if found:
            return found
    executable_names = (("aapt.exe", "aapt2.exe") if os.name == "nt" else ("aapt", "aapt2"))
    for directory in _build_tools_dirs():
        for name in executable_names:
            candidate = directory / name
            if candidate.is_file():
                return str(candidate)
    return None


def find_apksigner() -> str | None:
    """Locate apksigner using PATH or the Android SDK installed on Actions."""
    for name in ("apksigner", "apksigner.bat"):
        found = shutil.which(name)
        if found:
            return found
    executable_names = (
        ("apksigner.bat", "apksigner") if os.name == "nt" else ("apksigner",)
    )
    for directory in _build_tools_dirs():
        for name in executable_names:
            candidate = directory / name
            if candidate.is_file():
                return str(candidate)
    return None


_CERT_DIGEST_RE = re.compile(
    r"certificate SHA-256 digest:\s*([0-9a-fA-F:]+)", re.IGNORECASE
)


def normalize_cert_sha256(value: str) -> str:
    """Normalize a certificate SHA-256 digest to lowercase hex, no colons."""
    return re.sub(r"[^0-9a-fA-F]", "", value).lower()


def _certs_from_apksigner(apksigner: str, path: Path) -> set[str]:
    try:
        result = subprocess.run(
            [apksigner, "verify", "--print-certs", str(path)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
    except OSError as error:
        raise ApkIdentityError(f"could not start apksigner for {path}: {error}") from error
    if result.returncode != 0:
        diagnostics = (result.stderr or result.stdout or "unknown error").strip()
        raise ApkIdentityError(
            f"apksigner could not verify {path}: {diagnostics[:300]}"
        )
    return {
        normalize_cert_sha256(match)
        for match in _CERT_DIGEST_RE.findall(result.stdout or "")
    }


def read_signing_certs(path: Path) -> list[set[str]]:
    """Return the signer certificate digests of an APK or split container.

    The result holds one digest set per APK: a single entry for a plain
    APK, one entry per nested module for a split container. An empty set
    means apksigner verified the file but reported no signer (unsigned or
    unparseable output); callers that require a certificate must treat
    that as a failure.
    """
    apksigner = find_apksigner()
    if not apksigner:
        raise ApkIdentityError(
            "Android build-tools apksigner was not found; cannot verify APK signing certificate"
        )
    if path.suffix.casefold() == ".apk":
        return [_certs_from_apksigner(apksigner, path)]
    try:
        with zipfile.ZipFile(path) as archive:
            nested = sorted(
                (name for name in archive.namelist() if name.casefold().endswith(".apk") and not name.endswith("/")),
                key=_nested_apk_priority,
            )
            if not nested:
                raise ApkIdentityError(f"split container contains no nested APK files: {path}")
            cert_sets: list[set[str]] = []
            with tempfile.TemporaryDirectory(prefix="apk-certs-") as directory:
                for index, name in enumerate(nested):
                    extracted = Path(directory) / f"module-{index}.apk"
                    with archive.open(name) as source, extracted.open("wb") as target:
                        shutil.copyfileobj(source, target)
                    cert_sets.append(_certs_from_apksigner(apksigner, extracted))
            return cert_sets
    except zipfile.BadZipFile as error:
        raise ApkIdentityError(f"APK input is not a readable ZIP archive: {path}") from error
    except (RuntimeError, EOFError, OSError) as error:
        # Encrypted or truncated entries surface as raw RuntimeError /
        # EOFError / OSError from zipfile; classify them like any other
        # unreadable archive so callers see ApkIdentityError.
        raise ApkIdentityError(f"APK input could not be extracted: {path}: {error}") from error


def verify_signing_cert(path: Path, expected_sha256: str) -> None:
    """Fail closed unless every APK in ``path`` carries the expected signer.

    Patching discards the original signature, so the download is the only
    point where a re-signed counterfeit can be caught: package and version
    alone say nothing about who produced the file. When the app metadata
    pins ``signing_cert_sha256`` this check is mandatory -- a missing
    apksigner, an unsigned module, or a different signer all reject the
    download.
    """
    expected = normalize_cert_sha256(expected_sha256)
    if len(expected) != 64:
        raise ApkIdentityError(
            f"configured signing certificate is not a SHA-256 digest: {expected_sha256!r}"
        )
    for certs in read_signing_certs(path):
        if expected not in certs:
            actual = ", ".join(sorted(certs)) or "none"
            raise ApkIdentityError(
                "APK signing certificate mismatch: expected "
                f"{expected}, actual {actual} in {path}"
            )


def parse_badging(output: str) -> ApkIdentity:
    match = _PACKAGE_RE.search(output)
    if not match:
        raise ApkIdentityError("aapt output did not contain APK package identity")
    code = match.group("code").strip() or None
    return ApkIdentity(
        package_name=match.group("package").strip(),
        version_name=match.group("name").strip(),
        version_code=code,
    )


def _read_plain_apk_identity(path: Path, aapt: str) -> ApkIdentity:
    try:
        result = subprocess.run(
            [aapt, "dump", "badging", str(path)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
    except OSError as error:
        raise ApkIdentityError(f"could not start aapt for {path}: {error}") from error
    try:
        identity = parse_badging(result.stdout)
    except ApkIdentityError:
        if result.returncode != 0:
            diagnostics = (result.stderr or result.stdout or "unknown error").strip()
            raise ApkIdentityError(f"aapt could not read APK identity for {path}: {diagnostics[:300]}")
        raise
    return identity


def _nested_apk_priority(name: str) -> tuple[int, str]:
    normalized = name.replace("\\", "/").casefold()
    basename = normalized.rsplit("/", 1)[-1]
    if basename == "base.apk":
        return (0, normalized)
    if "base-master" in basename or basename.startswith("base-"):
        return (1, normalized)
    return (2, normalized)


def read_identity(path: Path) -> ApkIdentity:
    """Return package/version identity for a plain APK or split container."""
    aapt = find_aapt()
    if not aapt:
        raise ApkIdentityError("Android build-tools aapt/aapt2 was not found; cannot verify APK identity")

    if path.suffix.casefold() == ".apk":
        return _read_plain_apk_identity(path, aapt)

    try:
        with zipfile.ZipFile(path) as archive:
            nested = sorted(
                (name for name in archive.namelist() if name.casefold().endswith(".apk") and not name.endswith("/")),
                key=_nested_apk_priority,
            )
            if not nested:
                raise ApkIdentityError(f"split container contains no nested APK files: {path}")
            errors: list[str] = []
            error_indexes: set[int] = set()
            identities: list[tuple[int, ApkIdentity]] = []
            with tempfile.TemporaryDirectory(prefix="apk-identity-") as directory:
                for index, name in enumerate(nested):
                    extracted = Path(directory) / f"candidate-{index}.apk"
                    with archive.open(name) as source, extracted.open("wb") as target:
                        shutil.copyfileobj(source, target)
                    try:
                        identity = _read_plain_apk_identity(extracted, aapt)
                    except ApkIdentityError as error:
                        errors.append(f"{name}: {error}")
                        error_indexes.add(index)
                        continue
                    identities.append((index, identity))
            # RC-C C-A10: base.apk carries the container's identity. If it
            # is present but unreadable, a parseable split must not silently
            # substitute its identity for the whole container.
            if (
                nested
                and nested[0].replace("\\", "/").casefold().rsplit("/", 1)[-1]
                == "base.apk"
                and 0 in error_indexes
            ):
                raise ApkIdentityError(
                    f"base.apk in split container is unreadable: {path}: {errors[0]}"
                )
            if identities:
                _, best = min(identities, key=lambda item: (0 if item[1].version_name else 1, item[0]))
                return best
    except zipfile.BadZipFile as error:
        raise ApkIdentityError(f"APK input is not a readable ZIP archive: {path}") from error
    except (RuntimeError, EOFError, OSError) as error:
        raise ApkIdentityError(f"APK input could not be extracted: {path}: {error}") from error

    raise ApkIdentityError(f"could not read identity from nested APKs in {path}: {'; '.join(errors[:3])}")


def _is_split_container(path: Path) -> bool:
    """Whether ``path`` is a split container rather than a plain APK.

    Mirrors :func:`read_identity`, which treats any non-``.apk`` input
    as a container of nested modules.
    """
    return path.suffix.casefold() != ".apk"


def validate_identity(
    path: Path,
    expected_package: str,
    expected_candidate: VersionCandidate | None = None,
    *,
    require_japanese: bool = True,
    expected_signing_cert_sha256: str | None = None,
) -> ApkIdentity:
    """Verify package/version and inspect Japanese resources in the payload.

    When ``expected_signing_cert_sha256`` is given (from the app metadata)
    the signer check runs first and fails closed; see
    :func:`verify_signing_cert`. When ``require_japanese`` is set, a
    payload proven to have no Japanese resources is rejected -- callers
    serving region-specific flows that may legitimately lack them pass
    ``require_japanese=False`` explicitly.
    """
    if expected_signing_cert_sha256:
        verify_signing_cert(path, expected_signing_cert_sha256)
    identity = read_identity(path)
    if identity.package_name != expected_package:
        raise ApkIdentityError(f"APK package mismatch: expected {expected_package}, actual {identity.package_name}")
    if expected_candidate and not expected_candidate.matches(identity.version_name, identity.version_code):
        raise ApkIdentityError(
            "APK version mismatch: expected "
            f"{expected_candidate.describe()}, actual {identity.version_code or '?'} ({identity.version_name})"
        )
    inspection = inspect_japanese_resources(path)
    if inspection.status is JapaneseResourceStatus.PRESENT:
        logging.info("Japanese resources: present (%s)", inspection.detail)
    elif inspection.status is JapaneseResourceStatus.ABSENT:
        # RC-C C-A7: split containers used to be exempt wholesale, but the
        # container inspection already examines every nested module — ABSENT
        # means none of them carries Japanese resources. Reject like a plain
        # APK when Japanese support is required.
        if require_japanese:
            raise ApkIdentityError(
                "APK has no Japanese resources but Japanese support is "
                f"required: {inspection.detail}"
            )
        logging.warning(
            "⚠️  Japanese resources: absent; Japanese support may be unavailable: %s",
            inspection.detail,
        )
    else:
        # RC-C C-A6: UNVERIFIED (aapt missing/failing, unreadable archive)
        # used to continue the build on a guess. When Japanese support is
        # required, an unverifiable APK fails closed.
        if require_japanese:
            raise ApkIdentityError(
                "Japanese resources could not be verified but Japanese "
                f"support is required: {inspection.detail}"
            )
        logging.warning(
            "⚠️  Japanese resources: unverified; continuing build: %s",
            inspection.detail,
        )
    return ApkIdentity(
        identity.package_name,
        identity.version_name,
        identity.version_code,
        inspection.status.value,
        inspection.detail,
    )
