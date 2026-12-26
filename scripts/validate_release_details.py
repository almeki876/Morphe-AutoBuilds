"""Validate release-detail inputs before public indexing.

Most apps are single-source and can be represented directly from their actual
build report. Gboard ships four side-by-side legs. The Jason leg is an
integrated build (Jason plus conflict-reviewed supplemental additions);
PixelBoard, Panta and GboardSamsung are separate legs. This check prevents
a release-details page from claiming a leg when a required or supplemental
patch silently disappeared, or when two legs collapse to one package name.
"""

from __future__ import annotations

import json
import os
from pathlib import Path


BUILD_ROOT = Path(os.getenv("BUILD_RESULT_ROOT", "details-input/build"))
PATCH_CONFIG = Path(os.getenv("PATCH_CONFIG_PATH", "my-patch-config.json"))

GBOARD_EXTRA_SOURCES = (
    "adobo",
    "morning-entree",
    "rambler-enhancements",
    "gboard-tweaks",
    "encarnian",
)
GBOARD_LEG_PACKAGES = {
    "jason": "dev.jason.com.google.android.inputmethod.latin",
    "pixelboard": "com.akshaykadam.pixelboard",
    "panta": "dev.mozkey.panta.gboard",
    "gboard-samsung": "gboardsamsung.com.google.android.inputmethod.latin",
}
CONFLICT_SUPPRESSED = {
    "adobo": {
        "Enable OCR feature",
        "Enable access points menu redesign",
        "Enable key shape selection",
    },
    "morning-entree": {"Change package name"},
    "rambler-enhancements": {"App Name & ID"},
    "gboard-tweaks": {"KeyShortcut"},
    "encarnian": {
        "Encarnian Frosted Glass",
        "Rounded Keyboard Panel + Toolbar Clearance",
    },
}


def _json(path: Path) -> object | None:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def _reports() -> list[dict]:
    reports: list[dict] = []
    for path in BUILD_ROOT.rglob("*.json") if BUILD_ROOT.exists() else ():
        payload = _json(path)
        if isinstance(payload, dict) and payload.get("app_name") and payload.get("source"):
            reports.append(payload)
    return reports


def _gboard_config() -> dict[str, dict]:
    payload = _json(PATCH_CONFIG)
    if not isinstance(payload, dict):
        raise RuntimeError("my-patch-config.json is unavailable")
    result: dict[str, dict] = {}
    for item in payload.get("patch_list") or []:
        if isinstance(item, dict) and item.get("app_name") == "gboard":
            result[str(item.get("source"))] = item
    return result


def _names(entry: dict, field: str) -> set[str]:
    return {
        str(name)
        for name in (entry.get(field) or [])
        if str(name).strip()
    }


def _gboard_expected(config: dict[str, dict]) -> dict[str, set[str]]:
    result: dict[str, set[str]] = {}
    for source in GBOARD_EXTRA_SOURCES:
        entry = config.get(source)
        if entry is None:
            raise RuntimeError(f"Gboard config is missing supplemental source {source}")
        result[source] = _names(entry, "force_enable") - CONFLICT_SUPPRESSED.get(
            source, set()
        )
    return result


def validate() -> None:
    reports = _reports()
    successful = [report for report in reports if report.get("status") == "success"]
    if not successful:
        raise RuntimeError("No successful build reports were downloaded")

    gboard_reports = [
        report
        for report in successful
        if report.get("app_name") == "gboard"
    ]
    if not gboard_reports:
        return

    config = _gboard_config()
    seen: set[str] = set()
    packages: set[str] = set()
    for report in gboard_reports:
        source = str(report.get("source"))
        if source in seen:
            raise RuntimeError(f"Duplicate successful Gboard report for {source}")
        seen.add(source)
        expected_package = GBOARD_LEG_PACKAGES.get(source)
        if expected_package is None:
            raise RuntimeError(
                f"Successful Gboard report uses non-leg source {source}; "
                "supplemental sources ship inside the Jason leg"
            )
        output_package = str(report.get("output_package") or "")
        if output_package != expected_package:
            raise RuntimeError(
                f"Gboard {source} output package {output_package!r} "
                f"!= fixed leg package {expected_package!r}"
            )
        if output_package in packages:
            raise RuntimeError(f"Gboard legs share output package {output_package}")
        packages.add(output_package)

        applied = {str(name) for name in (report.get("applied_patches") or [])}
        entry = config.get(source)
        if entry is None:
            raise RuntimeError(f"Gboard config is missing leg source {source}")
        missing = sorted(_names(entry, "required") - applied)
        if source == "jason":
            for extra_source, names in _gboard_expected(config).items():
                missing.extend(
                    f"{extra_source}: {name}"
                    for name in sorted(names - applied)
                )
        if missing:
            raise RuntimeError(
                f"Gboard {source} verification failed; patch(es) "
                "were not reported as Applied: " + ", ".join(missing)
            )

    print(
        "Gboard leg verification passed: "
        + ", ".join(
            f"{source}={GBOARD_LEG_PACKAGES[source]}" for source in sorted(seen)
        )
    )


def main() -> None:
    validate()


if __name__ == "__main__":
    main()
