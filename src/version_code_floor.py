"""Never publish a versionCode below the historical maximum per package.

Patch bundles pin supported app versions, so a build can legitimately
pick an older base APK than a previous release shipped (AdGuard
4.16.1 vc42421001 -> 4.14.68 vc10330100, 2026-12-13). Android rejects
that update as a downgrade (STATUS_FAILURE_INVALID in ObtainX) even
though the signature matches. The floor registry records the highest
versionCode ever published per package; a build below its floor has
its manifest versionCode raised to the floor before align/sign
(equal codes update fine), and the signed APK is re-checked so a
regression can never reach a release. INT_MAX-pinned packages
(YouTube variants) simply carry INT_MAX as their floor.
"""

from __future__ import annotations

import json
from pathlib import Path

from src import manifest_split_fix

FLOORS_FILE = Path(__file__).resolve().parents[1] / "version-code-floors.json"

# Android versionCode is a signed 32-bit value; INT_MAX itself is a
# legitimate floor (the YouTube variants are pinned there).
MAX_VERSION_CODE = 2147483647


class VersionCodeFloorError(RuntimeError):
    """The floor registry is unreadable or an APK is below its floor."""


def is_valid_version_code(value: object) -> bool:
    """Whether ``value`` can be a published versionCode / floor.

    ``bool`` is an ``int`` subclass, so a registry entry of ``true``
    used to load as floor 1 and silently disarm the downgrade guard
    for that package; a code above INT_MAX cannot be written into a
    manifest and would fail every later build of the package.  Both
    are corruption, not floors (PDCA P-36).
    """
    return (
        isinstance(value, int)
        and not isinstance(value, bool)
        and 1 <= value <= MAX_VERSION_CODE
    )


def _validate_floors(floors: dict, context: str) -> dict[str, int]:
    if not isinstance(floors, dict) or not all(
        isinstance(package, str)
        and bool(package.strip())
        and is_valid_version_code(code)
        for package, code in floors.items()
    ):
        raise VersionCodeFloorError(
            f"version-code floor registry is malformed ({context})"
        )
    return dict(floors)


def load_floors(path: Path = FLOORS_FILE) -> dict[str, int]:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise VersionCodeFloorError(
            f"version-code floor registry unreadable: {error}"
        ) from error
    return _validate_floors(raw, str(path))


def apply_floor(apk: Path, floors: dict[str, int] | None = None) -> tuple[str, int, int]:
    """Raise apk's versionCode to its package floor if below it.

    Returns (package, version_code_after, floor). Packages without a
    recorded floor pass through unchanged (floor 0); the successful-
    state job records them after their first publication.
    """
    if floors is None:
        floors = load_floors()
    else:
        floors = _validate_floors(floors, "apply_floor argument")
    package, code = manifest_split_fix.package_and_version_code(apk)
    floor = floors.get(package, 0)
    if code < floor:
        manifest_split_fix.rewrite_version_code(apk, floor)
        return package, floor, floor
    return package, code, floor


def verify_floor(apk: Path, floors: dict[str, int] | None = None) -> tuple[str, int]:
    """Fail closed if the (signed) APK is below its package floor."""
    if floors is None:
        floors = load_floors()
    else:
        floors = _validate_floors(floors, "verify_floor argument")
    package, code = manifest_split_fix.package_and_version_code(apk)
    floor = floors.get(package, 0)
    if code < floor:
        raise VersionCodeFloorError(
            f"{package} versionCode {code} is below the published "
            f"historical maximum {floor}; Android would reject the "
            "update as a downgrade"
        )
    return package, code


def merge_floors(
    floors: dict[str, int], published: dict[str, int]
) -> dict[str, int]:
    """Historical maxima only ever move up.

    Both sides are validated with the registry rules: silently
    dropping an invalid published code here would hide exactly the
    corruption ``load_floors`` rejects, and writing it would poison
    the registry for every later build (PDCA P-36).
    """
    merged = _validate_floors(floors, "merge_floors floors argument")
    for package, code in _validate_floors(
        published, "merge_floors published argument"
    ).items():
        if code > merged.get(package, 0):
            merged[package] = code
    return merged
