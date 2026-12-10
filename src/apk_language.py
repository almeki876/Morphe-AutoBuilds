"""Inspect Japanese resources in APKs and split APK containers."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import os
import re
import subprocess
import tempfile
import zipfile
from pathlib import Path


class JapaneseResourceStatus(str, Enum):
    PRESENT = "present"
    ABSENT = "absent"
    UNVERIFIED = "unverified"


@dataclass(frozen=True)
class JapaneseResourceInspection:
    status: JapaneseResourceStatus
    detail: str
    evidence: str | None = None


class JapaneseResourceError(ValueError):
    """Backward-compatible error for callers that require a positive result."""


class JapaneseResourceVerificationUnavailable(JapaneseResourceError):
    """Backward-compatible error describing an unavailable inspection."""


_RESOURCE_PATH_RE = re.compile(
    r"(?:^|/)res/values-(?:ja(?:-rjp)?|b\+ja(?:\+jp)?)(?:-[^/]*)?/",
    re.IGNORECASE,
)
_JA_SPLIT_RE = re.compile(
    r"(?:^|/)(?:split[_-]?config[._-]|config[._-])ja(?:[._-]r?jp)?\.apk$",
    re.IGNORECASE,
)
_LOCALE_CONFIG_RE = re.compile(
    r"(?:android:)?name\s*=\s*['\"]ja(?:-JP)?['\"]", re.IGNORECASE
)


def _find_aapt() -> str | None:
    """Locate aapt/aapt2 in the pinned build-tools version only (RC9-01).

    Same rule as apk_identity.find_aapt: the pinned version only, no
    PATH lookup and no highest-version scan — the tool the Japanese
    gate reads resources with must be the exact pinned build-tools
    version.  The import is lazy (inside the function) so this
    module never pulls in apk_identity at import time.  Returns
    ``None`` when the pinned directory holds neither binary (the
    call site falls back to UNVERIFIED, never to a floating tool).
    """
    from src import apk_identity

    names = ("aapt2.exe", "aapt.exe") if os.name == "nt" else ("aapt2", "aapt")
    for directory in apk_identity.pinned_build_tools_dirs():
        for name in names:
            candidate = directory / name
            if candidate.is_file():
                return str(candidate)
    return None


def _resource_entry_evidence(names: list[str]) -> str | None:
    """Japanese evidence from actual resource entries only.

    This never treats a split module's *filename* as evidence:
    W1-03 -- a ``config.ja.apk`` entry name in a container must not
    certify Japanese resources for a set whose ja module is corrupt
    or whose resource table lacks Japanese. (The predecessor helper
    that did match filenames was removed in audit fix D3.)
    """
    for raw_name in names:
        name = raw_name.replace("\\", "/")
        if _RESOURCE_PATH_RE.search(name):
            return name
    return None


def _locale_config_evidence(archive: zipfile.ZipFile) -> str | None:
    candidates = {
        "res/xml/locales_config.xml",
        "res/xml/locale_config.xml",
        "res/xml/locale-config.xml",
    }
    for raw_name in archive.namelist():
        name = raw_name.replace("\\", "/").lower()
        if name not in candidates:
            continue
        try:
            text = archive.read(raw_name).decode("utf-8")
        except (KeyError, UnicodeDecodeError):
            continue
        if _LOCALE_CONFIG_RE.search(text):
            return raw_name
    return None


_AAPT2_VALUE_CONFIG_RE = re.compile(r"^\(([^)]*)\)")


def _config_is_japanese(config: str) -> bool:
    """Whether an aapt config string carries the Japanese locale.

    Config strings name the locale first: ``ja``, ``ja-rJP``,
    ``ja-port`` (legacy) or ``b+ja+JP`` (BCP 47). Only an exact ``ja``
    language token counts -- density/version qualifiers and resource
    names that merely contain "ja" never reach this helper.
    """
    normalized = config.strip().lower().replace("_", "-")
    if not normalized:
        return False
    if normalized.startswith("b+"):
        parts = normalized[2:].split("+")
        return bool(parts) and parts[0] == "ja"
    return normalized.split("-", 1)[0] == "ja"


def _aapt_resource_status(path: Path, aapt: str) -> JapaneseResourceInspection:
    try:
        result = subprocess.run(
            [aapt, "dump", "resources", str(path)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            # A hung aapt must not stall the inspection indefinitely;
            # real dumps complete in tens of seconds even for the
            # largest APKs (C2-09).
            timeout=300,
        )
    except subprocess.TimeoutExpired:
        return JapaneseResourceInspection(
            JapaneseResourceStatus.UNVERIFIED,
            "aapt timed out after 300s",
        )
    except OSError as error:
        return JapaneseResourceInspection(
            JapaneseResourceStatus.UNVERIFIED,
            f"aapt could not start: {error}",
        )
    if result.returncode != 0:
        diagnostics = (result.stderr or result.stdout or "unknown error").strip()
        return JapaneseResourceInspection(
            JapaneseResourceStatus.UNVERIFIED,
            f"aapt exited with {result.returncode}: {diagnostics[:300]}",
        )
    for line in result.stdout.splitlines():
        normalized = line.strip().lower().replace("_", "-")
        if re.search(r"\bconfig\s+\(?[^\s)]*\bja(?:-r?jp)?(?:\b|$)", normalized):
            return JapaneseResourceInspection(
                JapaneseResourceStatus.PRESENT, "aapt resource configuration", line.strip()
            )
        if re.search(r"\blocale\s+\(?ja(?:-r?jp)?(?:\b|$)", normalized):
            return JapaneseResourceInspection(
                JapaneseResourceStatus.PRESENT, "aapt locale declaration", line.strip()
            )
        # aapt2 never prints "config ja" headers: it prefixes every
        # value with its configuration, e.g. ``(ja) "..."`` or
        # ``(ja) (array) size=7``. Only the first parenthesised token
        # on the line is a configuration; later parentheses belong to
        # the value. (C2-01: the header-only parser above made every
        # aapt2 inspection fall through to ABSENT.)
        if match := _AAPT2_VALUE_CONFIG_RE.match(normalized):
            if _config_is_japanese(match.group(1)):
                return JapaneseResourceInspection(
                    JapaneseResourceStatus.PRESENT,
                    "aapt resource configuration",
                    line.strip(),
                )
    return JapaneseResourceInspection(
        JapaneseResourceStatus.ABSENT,
        "aapt completed but no Japanese resource configuration was found",
    )


def _inspect_plain_apk(path: Path, aapt: str | None) -> JapaneseResourceInspection:
    try:
        with zipfile.ZipFile(path) as archive:
            # Audit D3 (A-gates): real resource entries and locale config
            # only. The predecessor helper also matched split
            # *filenames* among the entries, so a plain APK merely
            # containing an assets/config.ja.apk blob was certified
            # Japanese-present without any resource ever being read --
            # including on the signed deliverable's verification path.
            evidence = _resource_entry_evidence(
                archive.namelist()
            ) or _locale_config_evidence(archive)
    except (OSError, zipfile.BadZipFile) as error:
        return JapaneseResourceInspection(
            JapaneseResourceStatus.UNVERIFIED, f"APK archive could not be inspected: {error}"
        )
    if evidence:
        return JapaneseResourceInspection(
            JapaneseResourceStatus.PRESENT,
            "Japanese resource path or language split was found",
            evidence,
        )
    if not aapt:
        return JapaneseResourceInspection(
            JapaneseResourceStatus.UNVERIFIED,
            "aapt/aapt2 unavailable and no supplemental Japanese resource path was found",
        )
    return _aapt_resource_status(path, aapt)


def _is_plain_apk_by_content(path: Path) -> bool:
    """Content-based plain/container dispatch (HQ-C-04).

    Mirrors ``apk_identity.is_split_container`` (duplicated here to
    keep this module import-cycle-free): a root
    ``AndroidManifest.xml`` means plain APK whatever the filename;
    nested APK modules with no root manifest mean container. The
    suffix is only the fallback hint for archives carrying neither
    marker or unreadable archives.
    """
    try:
        with zipfile.ZipFile(path) as archive:
            names = {
                name.replace("\\", "/").lstrip("/")
                for name in archive.namelist()
            }
    except (OSError, zipfile.BadZipFile):
        return path.suffix.casefold() == ".apk"
    if "AndroidManifest.xml" in names:
        return True
    if any(
        name.casefold().endswith((".apk", ".xapk")) and not name.endswith("/")
        for name in names
    ):
        return False
    return path.suffix.casefold() == ".apk"


def inspect_japanese_resources(path: Path) -> JapaneseResourceInspection:
    """Return present, absent, or unverified without rejecting the APK."""
    aapt = _find_aapt()
    if _is_plain_apk_by_content(path):
        return _inspect_plain_apk(path, aapt)

    try:
        with zipfile.ZipFile(path) as archive:
            names = archive.namelist()
            # W1-03: only real resource entries count at the container
            # level. A ja-named split filename is evaluated per module
            # below, never as a standalone verdict for the whole set.
            evidence = _resource_entry_evidence(names)
            nested = [
                (name, archive.read(name))
                for name in names
                if name.casefold().endswith(".apk") and not name.endswith("/")
            ]
    except (OSError, zipfile.BadZipFile) as error:
        return JapaneseResourceInspection(
            JapaneseResourceStatus.UNVERIFIED,
            f"APK container could not be inspected: {error}",
        )
    if evidence:
        return JapaneseResourceInspection(
            JapaneseResourceStatus.PRESENT,
            "Japanese resource path was found",
            evidence,
        )
    if not nested:
        return JapaneseResourceInspection(
            JapaneseResourceStatus.UNVERIFIED, "split container contains no APKs"
        )

    results: list[JapaneseResourceInspection] = []
    with tempfile.TemporaryDirectory(prefix="apk-ja-check-") as directory:
        root = Path(directory)
        for index, (name, payload) in enumerate(nested):
            candidate = root / f"nested-{index}.apk"
            candidate.write_bytes(payload)
            # Batch O: a resource-less config split (no resources.arsc)
            # carries no evidence either way; aapt cannot read a resource
            # table from it, so letting it produce UNVERIFIED poisons the
            # container verdict even when a resource-bearing split was
            # inspected and found ABSENT. Skip such modules unless their
            # own entries carry Japanese evidence.
            #
            # W1-03: a ja module WITH a resource table is judged by
            # aapt like any other module -- its name must not override
            # an ABSENT verdict -- and a ja module that cannot even be
            # opened is UNVERIFIED, never silently PRESENT via its
            # name. Audit D2 extends this to ja modules with no
            # resource table: no table means no Japanese resources, so
            # they are skipped like any other resource-less module.
            is_ja_split = bool(_JA_SPLIT_RE.search(name.replace("\\", "/")))
            try:
                with zipfile.ZipFile(candidate) as module:
                    module_names = module.namelist()
            except (OSError, zipfile.BadZipFile):
                module_names = None
            if module_names is not None:
                module_evidence = _resource_entry_evidence(module_names)
                if module_evidence:
                    return JapaneseResourceInspection(
                        JapaneseResourceStatus.PRESENT,
                        "Japanese resource path was found",
                        f"{name}: {module_evidence}",
                    )
                if "resources.arsc" not in module_names:
                    # Audit D2 (A-gates): a module with no resource table
                    # contains no Japanese resources by definition --
                    # even a ja-NAMED one. The filename is not evidence
                    # (W1-03); a truncated/emptied ja split must not
                    # certify the container. It contributes no evidence
                    # either way, exactly like any resource-less split.
                    continue
            elif is_ja_split:
                results.append(
                    JapaneseResourceInspection(
                        JapaneseResourceStatus.UNVERIFIED,
                        f"Japanese split module could not be read: {name}",
                    )
                )
                continue
            result = _inspect_plain_apk(candidate, aapt)
            if result.status is JapaneseResourceStatus.PRESENT:
                return JapaneseResourceInspection(
                    result.status,
                    result.detail,
                    f"{name}: {result.evidence or 'aapt'}",
                )
            results.append(result)
    if not results:
        return JapaneseResourceInspection(
            JapaneseResourceStatus.UNVERIFIED,
            "no nested APK carries a resource table",
        )
    unavailable = next(
        (item for item in results if item.status is JapaneseResourceStatus.UNVERIFIED),
        None,
    )
    if unavailable:
        return unavailable
    return JapaneseResourceInspection(
        JapaneseResourceStatus.ABSENT,
        "all nested APKs were inspected; no Japanese resources were found",
    )


def contains_japanese(path: Path) -> bool:
    """Compatibility helper; use inspect_japanese_resources for three-state results."""
    return inspect_japanese_resources(path).status is JapaneseResourceStatus.PRESENT
