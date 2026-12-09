"""Validate release APK assets and generate release metadata."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

# Single canonical stored-name rule (AO2-X-03): the function lives in
# scripts/draft_release.py and is imported here.  Both invocation
# styles must work — `python3 scripts/check_release_assets.py` from
# the repo root (scripts/ on sys.path, no package) and
# `scripts.check_release_assets` imported by tests (repo root on
# sys.path) — so try the package import first and fall back to the
# plain-module import.
try:
    from scripts.draft_release import github_asset_name
except ImportError:  # plain-script run
    from draft_release import github_asset_name  # type: ignore[no-redef]


REPORT_ROOT = Path("build-results")
RELEASE_DIR = Path("release-apks")


def write_output(name: str, value: str) -> None:
    output = os.getenv("GITHUB_OUTPUT")
    if not output:
        raise RuntimeError("GITHUB_OUTPUT is required")
    with Path(output).open("a", encoding="utf-8") as handle:
        handle.write(f"{name}={value}\n")


def expected_output_apks(report_root: Path = REPORT_ROOT) -> set[str]:
    """APK file names recorded by successful per-pair build reports.

    The workflow already supplies EXPECTED_MATRIX to this step, but
    the authoritative per-pair output names live in the build
    reports' ``output_apks`` (the shipped file name cannot be derived
    from the (app, source) pair).  A successful pair whose recorded
    outputs never arrived in release-apks means the collect step lost
    them — the release must not proceed as if the build had failed
    silently.
    """
    names: set[str] = set()
    if not report_root.is_dir():
        return names
    for path in sorted(report_root.glob("*.json")):
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(payload, dict):
            continue
        if str(payload.get("status") or "") != "success":
            continue
        for item in payload.get("output_apks") or []:
            if isinstance(item, str) and item:
                names.add(Path(item).name)
                names.add(github_asset_name(Path(item).name))
    return names


def expected_matrix() -> list | None:
    """The parsed EXPECTED_MATRIX, or None when unset (outside release CI).

    Mirrors ``release_notes._successful_release_matrix``'s parsing:
    the workflow supplies the full build matrix as a JSON array.
    """
    raw = os.environ.get("EXPECTED_MATRIX", "").strip()
    if not raw:
        return None
    parsed = json.loads(raw)
    if not isinstance(parsed, list):
        raise ValueError("EXPECTED_MATRIX must be a JSON array")
    return parsed


def main() -> int:
    apks = sorted(path.name for path in RELEASE_DIR.glob("*.apk"))
    total = len(apks)
    print(f"Total APKs built: {total}")
    if total == 0:
        print("::error::No APK artifacts were produced. Refusing to report a successful release job.")
        write_output("skip_release", "true")
        return 1

    expected = expected_output_apks()
    matrix = expected_matrix()
    if not matrix:
        # Fail closed (RC-C R-A6): without EXPECTED_MATRIX the whole
        # missing/unexpected validation below is skipped and the step
        # reports skip_release=false with no evidence — the workflow
        # always supplies the variable to this step, so its absence
        # (or an empty matrix alongside built APKs) is an anomaly.
        print(
            "::error::EXPECTED_MATRIX is not set; refusing to "
            "validate release assets without the expected build "
            "matrix."
        )
        write_output("skip_release", "true")
        return 1
    if matrix and not expected:
        # AO-X-10: the run was supposed to build pairs, yet no
        # successful build report survived to name their outputs.
        # Passing here would leave prepare_release_assets' legacy
        # glob fallback free to ship whatever happens to sit in
        # release-apks/, so fail closed instead.
        print(
            "::error::EXPECTED_MATRIX lists "
            f"{len(matrix)} build pair(s) but no successful build "
            "reports were found; refusing to validate release assets "
            "without them."
        )
        write_output("skip_release", "true")
        return 1

    if expected or matrix is not None:
        # Canonicalize BOTH sides through github_asset_name before
        # any set operation: recorded names may carry spaces
        # ("351.11 - Stable") while the files in release-apks carry
        # the GitHub-sanitized asset names.  Comparing the raw
        # recorded form against on-disk names reported the shipped
        # Discord APK as "missing" — the run-#12 failure at this
        # exact step.
        expected_assets = {github_asset_name(name) for name in expected}
        actual_assets = {github_asset_name(name) for name in apks}
        missing = sorted(expected_assets - actual_assets)
        if missing:
            print(
                "::error::APK(s) recorded as built successfully are "
                "missing from release-apks: " + ", ".join(missing)
            )
            write_output("skip_release", "true")
            return 1
        unexpected = sorted(actual_assets - expected_assets)
        if unexpected:
            # AO-X-10: an APK with no successful build report behind
            # it is an error, not a warning — this layer sets
            # skip_release and must not be the weakest link.
            print(
                "::error::APK(s) in release-apks have no successful "
                "build report: " + ", ".join(unexpected)
            )
            write_output("skip_release", "true")
            return 1

    write_output("skip_release", "false")
    subprocess.run([sys.executable, "-m", "scripts.release_metadata"], check=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
