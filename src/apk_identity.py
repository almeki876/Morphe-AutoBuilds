"""Read and validate package/version identity from APK inputs."""

from __future__ import annotations

from collections.abc import Collection

from dataclasses import dataclass, replace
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
from src.manifest_split_fix import ManifestSplitFixError, required_split_types
from src.versioning import VersionCandidate


_PACKAGE_RE = re.compile(
    r"^package:\s+name='(?P<package>[^']+)'"
    r"\s+versionCode='(?P<code>[^']*)'"
    r"\s+versionName='(?P<name>[^']*)'",
    re.MULTILINE,
)


class ApkIdentityError(ValueError):
    """Raised when an APK identity cannot be read or does not match expectations.

    Carries a structured ``code`` (W2-65) so callers classify the
    failure by machine-readable category instead of substring-
    matching this message's prose.  Codes used here:

    - ``APK_SIGNER_MISMATCH`` -- signer differs from the pinned cert
      (or no signer could be read from a module).
    - ``APK_PACKAGE_MISMATCH`` / ``APK_VERSION_MISMATCH`` -- the
      payload is a different app / version than expected.
    - ``APK_IDENTITY_UNREADABLE`` -- tooling failures (apksigner /
      aapt missing, timed out, failed): the payload was never judged.
    - ``APK_VALIDATION_FAILED`` -- everything else (corrupt archive,
      split-structure violations, ...).
    """

    def __init__(self, message: str, *, code: str = "APK_VALIDATION_FAILED") -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class ApkIdentity:
    package_name: str
    version_name: str
    version_code: str | None
    japanese_resources: str = JapaneseResourceStatus.UNVERIFIED.value
    japanese_resources_detail: str = "not inspected"
    split_name: str | None = None
    # Observed signer certificate SHA-256 set, populated only when a
    # signer check ran (pin verification or the unpinned minimum).
    # Empty means "not checked", never "unsigned" -- an unsigned file
    # is rejected by those checks before an identity is returned.
    signer_sha256: tuple[str, ...] = ()


# Android build-tools version every signing/verification tool must
# come from (RC7-02 / AC-11).  36.0.0 is the newest build-tools
# installed in the GitHub-hosted ubuntu-24.04 runner image (image
# component list: 32.0.0, 33.0.3, 34.0.0, 35.0.0, 36.0.0) and is
# present in the local toolchain, so the pinned path is exercisable
# both in CI and locally.  There is deliberately NO environment
# override for the VERSION: an override would reintroduce the
# floating resolution this pin exists to remove.  To move the pin,
# change this constant (and the fixtures in
# tests/test_apksigner_integration.py).  The SDK *location* is a
# separate concern and IS environment-controllable; see _sdk_roots.
PINNED_BUILD_TOOLS_VERSION = "36.0.0"

# Well-known SDK location, consulted ONLY as a last-resort fallback
# when no environment source names a root (FB-03).  It must never be
# appended unconditionally: doing so leaked the host's SDK into tool
# resolution even when the environment explicitly pointed elsewhere,
# which is what forced the hermetic tests to stub _sdk_roots itself.
_DEFAULT_SDK_ROOT = Path("/usr/local/lib/android/sdk")

# Explicit override for the SDK root list (FB-03): an os.pathsep-
# separated list of SDK roots.  When set it is the ONLY source --
# ANDROID_HOME / ANDROID_SDK_ROOT and the well-known default are all
# ignored -- so tests and operators can make resolution fully
# hermetic without patching this function.  An empty value resolves
# to no roots at all (every finder then fails closed).
SDK_ROOTS_ENV_VAR = "MORPHE_SDK_ROOTS"


def _sdk_roots() -> list[Path]:
    """Resolve SDK roots with environment-authoritative precedence.

    1. ``MORPHE_SDK_ROOTS`` when set: the only source (pathsep list).
    2. ``ANDROID_HOME`` / ``ANDROID_SDK_ROOT`` when either is set:
       authoritative -- the well-known default is NOT added.
    3. Otherwise: the well-known default path as a fallback only.
    """
    override = os.getenv(SDK_ROOTS_ENV_VAR)
    if override is not None:
        return [
            Path(part) for part in override.split(os.pathsep) if part.strip()
        ]
    roots: list[Path] = []
    for env_name in ("ANDROID_HOME", "ANDROID_SDK_ROOT"):
        value = os.getenv(env_name)
        if value:
            root = Path(value)
            if root not in roots:
                roots.append(root)
    if roots:
        return roots
    return [_DEFAULT_SDK_ROOT]


def pinned_build_tools_dirs() -> list[Path]:
    """The pinned build-tools directory under each SDK root.

    Only this exact version directory is ever consulted for signing
    and verification tools.  A missing pinned directory is a hard
    failure at the call site (``None``), never a silent fall back to
    another installed version or to whatever ``PATH`` happens to hold.
    The SDK roots themselves come from :func:`_sdk_roots` (FB-03):
    every tool finder in this codebase -- here, in
    ``src/apk_language.py`` and in ``src/utils.py`` -- resolves
    through this single function, so the precedence rule applies
    everywhere at once.
    """
    return [
        root / "build-tools" / PINNED_BUILD_TOOLS_VERSION
        for root in _sdk_roots()
    ]


def find_aapt() -> str | None:
    """Locate aapt/aapt2 in the pinned build-tools version only (RC9-01).

    Same rule as :func:`find_apksigner`: the pinned version only, no
    PATH lookup and no highest-version scan — the tool that reads APK
    identity must be the exact pinned build-tools version, so a
    runner-image update can never silently swap it.  Returns ``None``
    when the pinned directory holds neither binary (the call site
    fails closed).
    """
    executable_names = (
        ("aapt.exe", "aapt2.exe") if os.name == "nt" else ("aapt", "aapt2")
    )
    for directory in pinned_build_tools_dirs():
        for name in executable_names:
            candidate = directory / name
            if candidate.is_file():
                return str(candidate)
    logging.error(
        "No aapt/aapt2 found in pinned build-tools %s",
        PINNED_BUILD_TOOLS_VERSION,
    )
    return None


def find_apksigner() -> str | None:
    """Locate apksigner in the pinned build-tools version only (RC7-02).

    No PATH lookup and no highest-version scan: the tool that signs
    and verifies releases must be the exact pinned build-tools
    version, so a runner-image update can never silently swap it.
    Returns ``None`` when the pinned directory holds no apksigner.
    """
    executable_names = (
        ("apksigner.bat", "apksigner") if os.name == "nt" else ("apksigner",)
    )
    for directory in pinned_build_tools_dirs():
        for name in executable_names:
            candidate = directory / name
            if candidate.is_file():
                return str(candidate)
    logging.error(
        "No apksigner found in pinned build-tools %s",
        PINNED_BUILD_TOOLS_VERSION,
    )
    return None


_CERT_DIGEST_RE = re.compile(
    r"certificate SHA-256 digest:\s*([0-9a-fA-F:]+)", re.IGNORECASE
)


def _signer_certs_from_apksigner_output(output: str) -> set[str]:
    """Extract APK signer certificate SHA-256 digests from apksigner output.

    ``apksigner verify --print-certs`` prints one
    ``certificate SHA-256 digest:`` line per signer -- but also one
    for the Source Stamp signer, whose certificate is NOT an APK
    signer and must not enter the per-module signer set (R7-B-11).
    The line shapes differ between build-tools releases: signers are
    ``Signer #1 certificate ...`` on 36.0.0 and ``V2 Signer:
    certificate ...`` / ``V3.0 Signer: certificate ...`` on 37.0.0,
    while the stamp is ``Source Stamp Signer certificate ...`` /
    ``Source Stamp Signer: certificate ...``. The stamp is therefore
    excluded by name, not by matching a signer prefix, so either
    spelling -- and any future signer-prefix change -- is handled.
    """
    certs: set[str] = set()
    for line in output.splitlines():
        if "source stamp" in line.casefold():
            continue
        match = _CERT_DIGEST_RE.search(line)
        if match:
            certs.add(normalize_cert_sha256(match.group(1)))
    return certs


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
            timeout=120,
        )
    except subprocess.TimeoutExpired as error:
        raise ApkIdentityError(f"apksigner timed out for {path} after 120s", code="APK_IDENTITY_UNREADABLE") from error
    except OSError as error:
        raise ApkIdentityError(f"could not start apksigner for {path}: {error}", code="APK_IDENTITY_UNREADABLE") from error
    if result.returncode != 0:
        diagnostics = (result.stderr or result.stdout or "unknown error").strip()
        raise ApkIdentityError(
            f"apksigner could not verify {path}: {diagnostics[:300]}",
            code="APK_IDENTITY_UNREADABLE",
        )
    return _signer_certs_from_apksigner_output(result.stdout or "")


def is_split_container(path: Path) -> bool:
    """Content-based plain/container dispatch (HQ-C-04).

    The filename suffix is only a hint, used when the content cannot
    be read or carries neither marker; the content wins on any
    disagreement. A ZIP with ``AndroidManifest.xml`` at its root is a
    plain APK even when named ``download.php``, ``.bin`` or nothing
    at all, and an archive with no root manifest but nested APK
    modules is a split container even when named ``.apk``. (The
    predecessor suffix dispatch deterministically rejected genuine
    single APKs whose server-assigned names lacked ``.apk`` -- the
    ``.part`` incident's defect class.)
    """
    try:
        with zipfile.ZipFile(path) as archive:
            names = {
                name.replace("\\", "/").lstrip("/")
                for name in archive.namelist()
            }
    except (OSError, zipfile.BadZipFile):
        return path.suffix.casefold() != ".apk"
    if "AndroidManifest.xml" in names:
        return False
    if any(
        name.casefold().endswith((".apk", ".xapk")) and not name.endswith("/")
        for name in names
    ):
        return True
    return path.suffix.casefold() != ".apk"


def read_signing_certs(path: Path) -> list[set[str]]:
    """Return the signer certificate digests of an APK or split container.

    The result holds one digest set per APK: a single entry for a plain
    APK, one entry per nested module for a split container. Each set
    holds only the APK signers -- the Source Stamp signer's digest is
    excluded (R7-B-11). An empty set means apksigner verified the file
    but reported no signer (unsigned or unparseable output); callers
    that require a certificate must treat that as a failure.
    """
    apksigner = find_apksigner()
    if not apksigner:
        raise ApkIdentityError(
            "Android build-tools apksigner was not found; cannot verify APK signing certificate",
            code="APK_IDENTITY_UNREADABLE",
        )
    if not is_split_container(path):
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


def verify_signer_present(path: Path) -> tuple[str, ...]:
    """Fail closed unless every module carries a valid, uniform signer.

    The minimum for apps without a recorded signer pin (HQ #8): the
    file must actually be signed -- apksigner verification must pass
    and report a non-empty signer set for every module -- and all
    modules of a split container must share that one signer set, as
    genuine splits do. This proves signedness and internal
    consistency only; it does not prove the signer is the publisher.
    The observed set is logged so it can be recorded as a pin once
    confirmed by a second independent route. Returns the observed
    signer set as a sorted tuple.
    """
    cert_sets = read_signing_certs(path)
    if not cert_sets or any(not certs for certs in cert_sets):
        raise ApkIdentityError(
            f"APK has no verifiable signer (unsigned module): {path}",
            code="APK_SIGNER_MISMATCH",
        )
    observed = cert_sets[0]
    if any(certs != observed for certs in cert_sets[1:]):
        raise ApkIdentityError(
            "split container modules carry different signer sets: "
            f"{[sorted(certs) for certs in cert_sets]} in {path}",
            code="APK_SIGNER_MISMATCH",
        )
    logging.info(
        "Observed signer certificate SHA-256 for %s: %s",
        path.name,
        ", ".join(sorted(observed)),
    )
    return tuple(sorted(observed))


def verify_signing_cert(
    path: Path, expected_sha256: str | Collection[str]
) -> tuple[str, ...]:
    """Fail closed unless every APK in ``path`` carries the expected signer.

    Patching discards the original signature, so the download is the only
    point where a re-signed counterfeit can be caught: package and version
    alone say nothing about who produced the file. When the app metadata
    pins ``signing_cert_sha256`` this check is mandatory -- a missing
    apksigner, an unsigned module, or a different signer all reject the
    download.

    The match is an EXACT set match per module (R7-B-11): the module's
    signer set must equal the pinned set. A module co-signed by the
    pinned signer plus any other signer is a different signing
    identity and is rejected; membership alone is not enough. A pin
    given as a collection covers a genuine APK Signature Scheme v3.1
    key rotation, where the genuine file carries the old and new
    signers together (yahoo-transit, LY Corporation): the set must
    match exactly, so a subset (only the new key) and a superset
    (both keys plus an extra signer) are both rejected.
    """
    raw_values = (
        [expected_sha256]
        if isinstance(expected_sha256, str)
        else list(expected_sha256)
    )
    expected = {normalize_cert_sha256(value) for value in raw_values}
    if not expected or any(len(value) != 64 for value in expected):
        raise ApkIdentityError(
            f"configured signing certificate is not a SHA-256 digest: {expected_sha256!r}"
        )
    for certs in read_signing_certs(path):
        if certs != expected:
            actual = ", ".join(sorted(certs)) or "none"
            raise ApkIdentityError(
                "APK signing certificate mismatch: expected "
                f"{', '.join(sorted(expected))}, actual {actual} in {path}",
                code="APK_SIGNER_MISMATCH",
            )
    return tuple(sorted(expected))


_PACKAGE_LINE_RE = re.compile(r"^package:[^\n]*", re.MULTILINE)
_SPLIT_TOKEN_RE = re.compile(r"\bsplit='([^']+)'")

# Split-name segments used by the required-split completeness check
# (W1-04): a requiredSplitTypes token such as ``base__abi`` is satisfied
# by any split module whose name carries a token of that category.
_ABI_SPLIT_TOKENS = frozenset(
    {"arm64_v8a", "armeabi_v7a", "armeabi", "x86_64", "x86"}
)
_DENSITY_SPLIT_TOKENS = frozenset(
    {
        "ldpi", "mdpi", "hdpi", "xhdpi", "xxhdpi", "xxxhdpi",
        "tvdpi", "nodpi",
    }
)


def _normalised_split_name(split_name: str) -> str:
    """Split name with every separator folded to ``_`` (audit D4).

    Split names are emitted in dotted (``config.arm64_v8a``),
    underscored (``config_arm64_v8a``) and hyphenated forms; folding
    the separators lets the canonical multi-part tokens (``arm64_v8a``)
    be recognised in every form.
    """
    return re.sub(r"[.\-]", "_", split_name.strip())


def _contains_token(normalised: str, token: str) -> bool:
    return f"_{token}_" in f"_{normalised}_"


# A locale segment: ISO language (2-3 lowercase letters) with an
# optional region, spelled ``CN``, ``-rCN`` or ``_rCN`` by aapt.
_LOCALE_SEGMENT_RE = re.compile(r"[a-z]{2,3}(_r?[A-Z]{2})?")


def _is_locale_split(split_name: str) -> bool:
    """Positive locale-split check (audit D5).

    The old heuristic accepted any short alphabetic segment anywhere
    in the name, so ``feature.foo`` satisfied a ``base__locale``
    requirement with no locale split present, while the genuine
    ``config.zh_rCN`` spelling was missed. A split counts as a locale
    split only when, after an optional leading ``config`` segment,
    the whole remaining name is exactly one locale segment.
    """
    parts = _normalised_split_name(split_name).split("_")
    if parts and parts[0] == "config":
        parts = parts[1:]
    if not parts:
        return False
    # Re-join region spellings the separator folding split apart:
    # ``zh_rCN`` arrives as ["zh", "rCN"], ``zh_CN`` as ["zh", "CN"].
    candidate = "_".join(parts)
    if _LOCALE_SEGMENT_RE.fullmatch(candidate) is None:
        return False
    return (
        candidate not in _ABI_SPLIT_TOKENS
        and candidate not in _DENSITY_SPLIT_TOKENS
    )


def _split_covers_category(split_name: str | None, category: str) -> bool:
    """Whether a split module name satisfies a required split category."""
    if not split_name:
        return False
    normalised = _normalised_split_name(split_name)
    if category == "abi":
        return any(
            _contains_token(normalised, token) for token in _ABI_SPLIT_TOKENS
        )
    if category == "density":
        return any(
            _contains_token(normalised, token)
            for token in _DENSITY_SPLIT_TOKENS
        )
    if category == "locale":
        return _is_locale_split(split_name)
    parts = normalised.split("_")
    return any(part == category or part.startswith(category) for part in parts)


def _is_base_identity(identity: ApkIdentity) -> bool:
    """Whether a module is the container's base module.

    Most base modules carry no ``split=`` attribute, but bundle-built
    bases can declare ``split='base'`` (the AAB base module name).
    Treating that as a config split rejected healthy Play containers
    as "no base module" (brave/claude/inshot/viber, 2026-12-11).
    """
    return identity.split_name is None or (
        _normalised_split_name(identity.split_name) == "base"
    )


def _required_split_satisfied(token: str, split_names: list[str]) -> bool:
    """Whether any nested module satisfies a requiredSplitTypes token.

    ``base__abi``/``base__density``/``base__locale`` are category
    requirements. Any other ``<name>__<kind>`` token (Brave's
    ``chrome__module``) names a feature module: it is satisfied by a
    split actually named ``<name>`` (or the full token), not by a
    split covering a ``module`` category -- the old category reading
    rejected every Brave container from every provider.
    """
    if "__" in token:
        name, category = token.rsplit("__", 1)
        if category in ("abi", "density", "locale"):
            return any(
                _split_covers_category(split, category) for split in split_names
            )
        wanted = {_normalised_split_name(name), _normalised_split_name(token)}
        return any(
            _normalised_split_name(split) in wanted for split in split_names
        )
    return any(_split_covers_category(split, token) for split in split_names)


def parse_badging(output: str) -> ApkIdentity:
    match = _PACKAGE_RE.search(output)
    if not match:
        raise ApkIdentityError("aapt output did not contain APK package identity", code="APK_IDENTITY_UNREADABLE")
    code = match.group("code").strip() or None
    split_name: str | None = None
    line = _PACKAGE_LINE_RE.search(output)
    if line:
        split_match = _SPLIT_TOKEN_RE.search(line.group(0))
        if split_match:
            split_name = split_match.group(1).strip() or None
    return ApkIdentity(
        package_name=match.group("package").strip(),
        version_name=match.group("name").strip(),
        version_code=code,
        split_name=split_name,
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
            timeout=120,
        )
    except subprocess.TimeoutExpired as error:
        raise ApkIdentityError(f"aapt timed out for {path} after 120s", code="APK_IDENTITY_UNREADABLE") from error
    except OSError as error:
        raise ApkIdentityError(f"could not start aapt for {path}: {error}", code="APK_IDENTITY_UNREADABLE") from error
    try:
        identity = parse_badging(result.stdout)
    except ApkIdentityError:
        if result.returncode != 0:
            diagnostics = (result.stderr or result.stdout or "unknown error").strip()
            raise ApkIdentityError(f"aapt could not read APK identity for {path}: {diagnostics[:300]}", code="APK_IDENTITY_UNREADABLE")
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
        raise ApkIdentityError("Android build-tools aapt/aapt2 was not found; cannot verify APK identity", code="APK_IDENTITY_UNREADABLE")

    if not is_split_container(path):
        return _read_plain_apk_identity(path, aapt)

    try:
        with zipfile.ZipFile(path) as archive:
            nested = sorted(
                (name for name in archive.namelist() if name.casefold().endswith(".apk") and not name.endswith("/")),
                key=_nested_apk_priority,
            )
            if not nested:
                raise ApkIdentityError(f"split container contains no nested APK files: {path}")
            errors: dict[int, str] = {}
            error_indexes: set[int] = set()
            identities: list[tuple[int, ApkIdentity]] = []
            base_manifest: bytes | None = None
            base_manifest_unreadable = False
            with tempfile.TemporaryDirectory(prefix="apk-identity-") as directory:
                for index, name in enumerate(nested):
                    extracted = Path(directory) / f"candidate-{index}.apk"
                    with archive.open(name) as source, extracted.open("wb") as target:
                        shutil.copyfileobj(source, target)
                    try:
                        identity = _read_plain_apk_identity(extracted, aapt)
                    except ApkIdentityError as error:
                        errors[index] = f"{name}: {error}"
                        error_indexes.add(index)
                        continue
                    identities.append((index, identity))
                    if _is_base_identity(identity) and base_manifest is None:
                        # Audit D8: the required-split check must read
                        # the CHOSEN BASE's manifest — the old loop
                        # kept scanning until ANY module's manifest
                        # read succeeded, silently substituting a
                        # split's manifest for the base's. Only a base
                        # module's own manifest is taken; when it
                        # cannot be read, base_manifest stays None
                        # (the check is skipped, never redirected).
                        try:
                            with zipfile.ZipFile(extracted) as module:
                                base_manifest = module.read("AndroidManifest.xml")
                        except Exception:
                            # HQ-M-15: remember the failure instead of
                            # silently leaving the required-split
                            # completeness check UNVERIFIED below.  Only
                            # a readable ZIP whose manifest entry cannot
                            # be read counts: a non-ZIP module was already
                            # judged by the identity reader itself.
                            base_manifest = None
                            if zipfile.is_zipfile(extracted):
                                base_manifest_unreadable = True
            # RC-C C-A10, extended by R7-B-05: a base module carries the
            # container's identity. If ANY priority-0/1 module
            # (base.apk / base-master* / base-*) is present but
            # unreadable, a parseable sibling must not silently
            # substitute its identity for the whole container -- the
            # original guard only fired when the base module was named
            # exactly ``base.apk``, so a corrupted ``base-master.apk``
            # let a foreign monolithic APK filed as a config split win.
            # A container with no base module at all keeps the existing
            # behaviour below: splits-only containers are judged by
            # ``_container_identity`` on their readable modules, so an
            # unreadable config split never triggers this guard.
            for index in sorted(error_indexes):
                if _nested_apk_priority(nested[index])[0] <= 1:
                    raise ApkIdentityError(
                        f"{nested[index]} in split container is unreadable: "
                        f"{path}: {errors[index]}"
                    )
            if base_manifest_unreadable:
                # HQ-M-15: fail closed.  Without the base module's
                # manifest the required-split completeness check in
                # _container_identity cannot run; passing the container
                # as UNVERIFIED let an incomplete split set through.
                raise ApkIdentityError(
                    f"base module manifest is unreadable in split container; "
                    f"required-split completeness cannot be verified: {path}",
                    code="APK_IDENTITY_UNREADABLE",
                )
            if identities:
                return _container_identity(path, identities, base_manifest)
    except zipfile.BadZipFile as error:
        raise ApkIdentityError(f"APK input is not a readable ZIP archive: {path}") from error
    except (RuntimeError, EOFError, OSError) as error:
        raise ApkIdentityError(f"APK input could not be extracted: {path}: {error}") from error

    raise ApkIdentityError(
        f"could not read identity from nested APKs in {path}: "
        f"{'; '.join(errors[index] for index in sorted(errors)[:3])}"
    )


def _container_identity(
    path: Path,
    identities: list[tuple[int, ApkIdentity]],
    base_manifest: bytes | None,
) -> ApkIdentity:
    """Derive a container's identity from its modules (W1-03/W1-04/W1-07).

    The base module (the one whose badging carries no ``split=``
    attribute) is authoritative. A container with no readable base
    module is rejected: previously any parseable split silently
    substituted its identity for the whole set, so a base-less download
    passed every gate. All modules must also agree on package, and on
    version name/code wherever they declare them, and the set must
    contain a module for every split category the base manifest marks
    required via ``android:requiredSplitTypes``.
    """
    bases = [identity for _, identity in identities if _is_base_identity(identity)]
    if not bases:
        raise ApkIdentityError(
            f"split container has no base module: {path} "
            "(every nested APK declares a split= attribute)"
        )
    packages = {identity.package_name for _, identity in identities}
    if len(packages) > 1:
        raise ApkIdentityError(
            f"split container mixes packages: {path}: {', '.join(sorted(packages))}"
        )
    codes = {
        identity.version_code
        for _, identity in identities
        if identity.version_code
    }
    if len(codes) > 1:
        raise ApkIdentityError(
            f"split container mixes version codes: {path}: {', '.join(sorted(codes))}"
        )
    names = {
        identity.version_name
        for _, identity in identities
        if identity.version_name
    }
    if len(names) > 1:
        raise ApkIdentityError(
            f"split container mixes version names: {path}: {', '.join(sorted(names))}"
        )
    base = bases[0]
    if not base.version_name and names:
        # Split modules routinely ship an empty versionName; a nameless
        # base inherits the set's single agreed version name.
        base = replace(base, version_name=next(iter(names)))
    if base.version_code is None and codes:
        # Audit D9: mirror the name repair for the code. A base that
        # omits versionCode inherits the set's single agreed code, so
        # downstream gates see the code the container demonstrably has.
        base = replace(base, version_code=next(iter(codes)))
    if base_manifest is not None:
        try:
            required = required_split_types(base_manifest)
        except ManifestSplitFixError as error:
            # Audit D8: an unreadable base manifest must fail the gate
            # closed, not silently disable the W1-04 required-split
            # check.
            raise ApkIdentityError(
                f"base manifest could not be parsed in {path}: {error}"
            ) from error
        split_names = [
            identity.split_name
            for _, identity in identities
            if identity.split_name
        ]
        for token in required:
            if token and not _required_split_satisfied(token, split_names):
                raise ApkIdentityError(
                    f"split container is missing a required split: {path}: "
                    f"base manifest requires {token!r} but no nested module "
                    f"satisfies it (nested splits: {split_names!r})"
                )
    return base


def _is_split_container(path: Path) -> bool:
    """Whether ``path`` is a split container rather than a plain APK.

    Content-based since HQ-C-04; see :func:`is_split_container`.
    Kept as a private alias for existing callers/tests.
    """
    return is_split_container(path)


def validate_identity(
    path: Path,
    expected_package: str,
    expected_candidate: VersionCandidate | None = None,
    *,
    expected_signing_cert_sha256: str | Collection[str] | None = None,
    allowed_package_names: Collection[str] = (),
    allowed_version_codes: Collection[str] = (),
    strict_version: bool = False,
    require_signer: bool = False,
) -> ApkIdentity:
    """Verify package/version of the payload.

    When ``expected_signing_cert_sha256`` is given (from the app metadata)
    the signer check runs first and fails closed; see
    :func:`verify_signing_cert`. Without a pin, ``require_signer``
    applies the unpinned minimum (HQ #8): every module must carry a
    valid, uniform, non-empty signer set (:func:`verify_signer_present`).
    Acquisition gates on original bytes pass it; merged/patched
    outputs must not, since merging and patching discard the original
    signature by construction.

    ``strict_version`` is the build/upload identity gate (HQ #7): the
    expected candidate must carry a resolved versionCode and the file
    must satisfy :meth:`VersionCandidate.matches_strict`. An explicit
    version whose code could not be resolved stops the leg here
    instead of degrading to a versionName-only comparison that any
    same-name sibling build (phone/TV, arch variant) would pass.
    Japanese resources are inspected and recorded on the returned
    identity only: since 2026-12-10 the Japanese-resources
    requirement is abolished by legislative ruling (target apps all
    carry Japanese), so the inspection never rejects.
    """
    signer_sha256: tuple[str, ...] = ()
    if expected_signing_cert_sha256:
        signer_sha256 = verify_signing_cert(path, expected_signing_cert_sha256)
    elif require_signer:
        signer_sha256 = verify_signer_present(path)
    identity = read_identity(path)
    if identity.split_name and not _is_base_identity(identity):
        # W1-03: a lone split module is not an installable app. Letting
        # it through lets a base-less download satisfy the identity gate
        # with a resource-only module's package name.
        raise ApkIdentityError(
            f"APK is a split module (split='{identity.split_name}'), "
            f"not a standalone base APK: {path}"
        )
    if identity.package_name != expected_package and identity.package_name not in allowed_package_names:
        raise ApkIdentityError(f"APK package mismatch: expected {expected_package}, actual {identity.package_name}", code="APK_PACKAGE_MISMATCH")
    # Patched-output only: a declared Change-version-code option rewrites
    # versionCode while versionName stays the gated release. Accept only
    # the exact declared code together with the gated version name.
    declared_code_ok = (
        expected_candidate is not None
        and identity.version_code in allowed_version_codes
        and expected_candidate.name_matches(identity.version_name)
    )
    if strict_version and not declared_code_ok:
        if expected_candidate is None or not expected_candidate.code:
            raise ApkIdentityError(
                "explicit version identity cannot be proven: no "
                "versionCode was resolved for "
                f"{expected_candidate.describe() if expected_candidate else 'the requested release'}; "
                "refusing to gate on the versionName alone",
                code="APK_VERSION_MISMATCH",
            )
        if not expected_candidate.matches_strict(
            identity.version_name, identity.version_code
        ):
            raise ApkIdentityError(
                "APK version mismatch: expected "
                f"{expected_candidate.describe()}, actual {identity.version_code or '?'} ({identity.version_name})",
                code="APK_VERSION_MISMATCH",
            )
    elif expected_candidate and not declared_code_ok and not expected_candidate.matches(identity.version_name, identity.version_code):
        raise ApkIdentityError(
            "APK version mismatch: expected "
            f"{expected_candidate.describe()}, actual {identity.version_code or '?'} ({identity.version_name})",
            code="APK_VERSION_MISMATCH",
        )
    inspection = inspect_japanese_resources(path)
    if inspection.status is JapaneseResourceStatus.PRESENT:
        logging.info("Japanese resources: present (%s)", inspection.detail)
    elif inspection.status is JapaneseResourceStatus.ABSENT:
        logging.warning(
            "⚠️  Japanese resources: absent (recorded only; not gated): %s",
            inspection.detail,
        )
    else:
        logging.warning(
            "⚠️  Japanese resources: unverified (recorded only; not gated): %s",
            inspection.detail,
        )
    return ApkIdentity(
        identity.package_name,
        identity.version_name,
        identity.version_code,
        inspection.status.value,
        inspection.detail,
        identity.split_name,
        signer_sha256,
    )
