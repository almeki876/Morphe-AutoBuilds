"""Collect built APK assets and append per-app build results to the job summary."""

from __future__ import annotations

import json
import os
import shutil
from pathlib import Path

# Single canonical stored-name rule (AO2-X-03): the function lives in
# scripts/draft_release.py and is imported here.  Both invocation
# styles must work — `python3 scripts/prepare_release_assets.py`
# from the repo root (scripts/ on sys.path, no package) and
# `scripts.prepare_release_assets` imported by tests (repo root on
# sys.path) — so try the package import first and fall back to the
# plain-module import.
try:
    from scripts.draft_release import github_asset_name
except ImportError:  # plain-script run
    from draft_release import github_asset_name  # type: ignore[no-redef]


def recorded_output_apks(report_root: Path) -> set[str]:
    """Output APK file names recorded by successful per-pair build reports.

    ``record_build_status.py`` writes the signed outputs of a successful
    build as ``apk=<name>`` lines in the status text and as an
    ``output_apks`` list in the report JSON (the shipped name cannot be
    derived from the (app, source) pair: the provenance metadata only
    names the BASE apk).  Either form is authoritative; failed pairs
    record no outputs.  This mirrors the attribution logic in
    ``draft_release``/``check_release_assets``.
    """
    names: set[str] = set()
    if not report_root.is_dir():
        print(
            f"::warning::Build report directory {report_root} is "
            "missing; no recorded build outputs are available."
        )
        return names
    for path in sorted(report_root.glob("*.json")):
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as error:
            # Never silent (RC-C R-A4): a dropped success report
            # removes that pair's outputs from the allow-list, and
            # the APKs are then skipped as unrecorded strays.
            print(
                f"::warning::Skipping unreadable build report "
                f"{path}: {error}"
            )
            continue
        if not isinstance(payload, dict):
            continue
        if str(payload.get("status") or "") != "success":
            continue
        if not payload.get("app_name") or not payload.get("source"):
            continue  # unattributed report proves nothing
        if (
            payload.get("lifecycle_status") == "success_partial"
            or payload.get("fully_applied") is False
        ):
            # Withheld partial build: never allow-list its APK for
            # the release even if a copy reached the draft.
            continue
        for item in payload.get("output_apks") or []:
            if isinstance(item, str) and item:
                names.add(Path(item).name)
                names.add(github_asset_name(Path(item).name))
    for path in sorted(report_root.glob("*.txt")):
        status: str | None = None
        apks: list[str] = []
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for line in lines:
            if "<<EOF" in line:
                # Everything past the first heredoc marker is free-form
                # log text, not key=value fields.
                break
            if line.startswith("apk=") and line[4:].strip():
                apks.append(line[4:].strip())
            elif line.startswith("status="):
                status = line.partition("=")[2].strip()
        if status == "success":
            for name in apks:
                names.add(Path(name).name)
                names.add(github_asset_name(Path(name).name))
    return names


def collect_apks(
    source: Path,
    destination: Path,
    allowed_names: set[str] | None = None,
) -> list[Path]:
    """Copy built APKs from ``source`` into ``destination``.

    When ``allowed_names`` is given, only APKs recorded as the output
    of a successful build are collected.  A bare ``*.apk`` glob also
    swept up anything else that happened to land in the tree — the
    rejected intermediate of a failed patch attempt, or the output of
    a pair whose build failed — and shipped it as a release asset.
    Skipped files are named in the log so the loss is never silent.
    """
    destination.mkdir(parents=True, exist_ok=True)
    collected: list[Path] = []
    if not source.is_dir():
        return collected
    seen: dict[str, Path] = {}
    for apk in sorted(source.rglob("*.apk")):
        if allowed_names is not None and apk.name not in allowed_names:
            print(
                "::warning::Skipping APK that no successful build "
                f"recorded as its output: {apk}"
            )
            continue
        previous = seen.get(apk.name)
        if previous is not None:
            # Ambiguous duplicate: quarantine BOTH copies (the leg
            # is excluded downstream) instead of refusing the
            # whole release (2026-12-11 fundamental rule).
            print(
                f"::warning::Duplicate APK file name {apk.name!r} "
                f"({previous} and {apk}); quarantining both copies."
            )
            target = destination / apk.name
            if target.is_file():
                target.unlink()
            collected = [c for c in collected if c.name != apk.name]
            seen[apk.name] = apk
            continue
        seen[apk.name] = apk
        target = destination / apk.name
        try:
            shutil.copy2(apk, target)
        except OSError as error:
            print(f"::warning::Could not copy {apk} ({error}); "
                  "its leg will be excluded downstream.")
            if target.is_file():
                target.unlink()
            continue
        collected.append(target)
    return collected


def append_build_results(report_root: Path, summary_path: str | None) -> None:
    if not summary_path:
        return
    reports = sorted(report_root.glob("*.txt")) if report_root.is_dir() else []
    with Path(summary_path).open("a", encoding="utf-8") as summary:
        summary.write("## Build results\n")
        if reports:
            for path in reports:
                summary.write(path.read_text(encoding="utf-8", errors="replace"))
        else:
            summary.write("No per-app build result artifacts were found.\n")


def main() -> int:
    print("Collecting built APKs...")
    report_root = Path("build-results")
    allowed = recorded_output_apks(report_root)
    if report_root.is_dir() and not allowed:
        # Fail closed (RC-C R-A5): reports exist but none recorded a
        # successful output — the old fallback disabled the filter
        # entirely and collected EVERY *.apk in the tree, including
        # failed builds' rejected intermediates.  The unfiltered
        # fallback remains only when there is no report directory at
        # all (a local or legacy flow with nothing to distinguish
        # recorded outputs from strays).
        print(
            f"::warning::Build reports exist under {report_root} "
            "but none recorded a successful build output; "
            "collecting no APKs (clean skip downstream)."
        )
        allowed = {"__none__"}
    collected = collect_apks(
        Path("all-apks"),
        Path("release-apks"),
        allowed if allowed else None,
    )
    print("APKs in release-apks:")
    for path in collected:
        print(f"  {path.name}")
    if not collected:
        print("  (none)")
    append_build_results(report_root, os.getenv("GITHUB_STEP_SUMMARY"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
