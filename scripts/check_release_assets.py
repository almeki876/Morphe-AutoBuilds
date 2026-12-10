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
    from scripts.draft_release import download_asset, github_asset_name, release_info
except ImportError:  # plain-script run
    from draft_release import download_asset, github_asset_name, release_info  # type: ignore[no-redef]


REPORT_ROOT = Path("build-results")
DOWNLOAD_ROOT = Path("download-results")
RELEASE_DIR = Path("release-apks")


def load_download_records(
    download_root: Path = DOWNLOAD_ROOT,
) -> dict[tuple[str, str], str]:
    """(app, source) -> download status, from collected download records.

    The download leg records its outcome for EVERY pair (success or
    failure) as ``{app}-{source}-download.txt`` with ``app=`` /
    ``source=`` / ``status=`` fields, and those records are collected
    alongside the build results.
    """
    records: dict[tuple[str, str], str] = {}
    if not download_root.is_dir():
        return records
    for path in sorted(download_root.rglob("*.txt")):
        fields: dict[str, str] = {}
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for line in lines:
            if line.startswith("traceback_or_error_tail"):
                break
            key, sep, value = line.partition("=")
            if sep and key in ("app", "source", "status"):
                fields[key] = value.strip()
        app = fields.get("app") or ""
        source = fields.get("source") or ""
        if app and source:
            records[(app, source)] = fields.get("status") or "unknown"
    return records


def published_release_exists() -> bool:
    """True when this tag's release is already published (audit A-C4).

    The resume scenario: a re-run of the create-release job after the
    release published.  Collect then restores nothing (transfer
    assets were deleted at finalization), so the total==0 branch must
    distinguish "nothing was built" from "already published" and let
    the Create Release step run its resume path.
    """
    tag = os.environ.get("RELEASE_TAG", "").strip()
    repository = os.environ.get("GITHUB_REPOSITORY", "").strip()
    if not tag or not repository:
        return False
    try:
        info = release_info(tag, repository)
    except Exception as error:  # noqa: BLE001 - absence of proof is not proof
        print(f"check_release_assets: release lookup failed for {tag}: {error}", file=sys.stderr)
        return False
    return bool(info and not info.get("isDraft"))


def stripped_draft_expected_apks() -> set[str] | None:
    """Expected APK set from a stripped draft's SHA256SUMS (HQ-H-33).

    After finalization strips the transfer assets (and a publish
    failure strands the draft), a re-run's collect restores the
    payload APKs but NOT the build reports — the transfer assets
    carrying them are gone by design.  The draft still carries
    SHA256SUMS.txt, uploaded before the strip, and that is the
    authoritative expected set for the recovery.  Returns None when
    this tag's release is not such a stripped draft.
    """
    tag = os.environ.get("RELEASE_TAG", "").strip()
    repository = os.environ.get("GITHUB_REPOSITORY", "").strip()
    if not tag or not repository:
        return None
    try:
        info = release_info(tag, repository)
    except Exception as error:  # noqa: BLE001 - absence of proof is not proof
        print(f"check_release_assets: release lookup failed for {tag}: {error}", file=sys.stderr)
        return None
    if not info or not info.get("isDraft"):
        return None
    names = {
        str(asset.get("name") or "") for asset in info.get("assets") or []
    }
    if "SHA256SUMS.txt" not in names:
        return None
    import tempfile

    with tempfile.TemporaryDirectory(prefix="stripped-sums-") as directory:
        sums_path = Path(directory) / "SHA256SUMS.txt"
        try:
            download_asset(tag, repository, "SHA256SUMS.txt", sums_path)
            text = sums_path.read_text(encoding="utf-8")
        except Exception as error:  # noqa: BLE001 - fall back to strict path
            print(f"check_release_assets: could not fetch SHA256SUMS for {tag}: {error}", file=sys.stderr)
            return None
    expected: set[str] = set()
    for line in text.splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) == 2:
            expected.add(github_asset_name(parts[1].lstrip("*")))
    return expected or None


def write_output(name: str, value: str) -> None:
    output = os.getenv("GITHUB_OUTPUT")
    if not output:
        raise RuntimeError("GITHUB_OUTPUT is required")
    with Path(output).open("a", encoding="utf-8") as handle:
        handle.write(f"{name}={value}\n")


def load_build_reports(
    report_root: Path = REPORT_ROOT,
) -> tuple[dict[tuple[str, str], dict], list[str]]:
    """Parse every build report, keyed by its (app, source) pair.

    Returns ``(reports, corrupt)``: ``reports`` maps each identified
    pair to its payload, and ``corrupt`` lists the report files that
    could not be read, parsed, or attributed to a pair.  Corrupt
    reports are DATA, not skips (C4-04): a report lost to corruption
    used to vanish silently here, taking its pair's expected outputs
    with it, so a pair whose report AND APK were both lost in collect
    disappeared from every set this script compares and the release
    proceeded green.
    """
    reports: dict[tuple[str, str], dict] = {}
    corrupt: list[str] = []
    if not report_root.is_dir():
        return reports, corrupt
    for path in sorted(report_root.glob("*.json")):
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            corrupt.append(path.name)
            continue
        if not isinstance(payload, dict):
            corrupt.append(path.name)
            continue
        app = str(payload.get("app_name") or "")
        source = str(payload.get("source") or "")
        if not app or not source:
            corrupt.append(path.name)
            continue
        reports[(app, source)] = payload
    return reports, corrupt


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
        if (
            payload.get("lifecycle_status") == "success_partial"
            or payload.get("fully_applied") is False
        ):
            # Partial builds are withheld by the upload gate, so
            # their APKs are legitimately absent from release-apks;
            # expecting them here refused the whole release
            # (2026-12-11 tail audit).  record_build_status now
            # also downgrades such reports to status=failure; this
            # guard covers reports recorded before that fix.
            continue
        for item in payload.get("output_apks") or []:
            if isinstance(item, str) and item:
                names.add(Path(item).name)
                names.add(github_asset_name(Path(item).name))
    return names


def draft_asset_names() -> set[str] | None:
    """Asset names on this tag's draft release, or None if unknown.

    Distinguishes the two ways a successfully-built APK can be
    missing from release-apks: its upload leg never completed (the
    APK is absent from the draft too — e.g. the upload job was
    cancelled by a timeout after its status bundle uploaded,
    2026-12-11 front run 48649207823) versus collect losing an APK
    that IS on the draft.  Only the first may be excluded; the
    second stays fail-closed.  None (no tag/repository configured,
    lookup failed, release not a draft) means "cannot prove", and
    the caller must fail closed.
    """
    tag = os.environ.get("RELEASE_TAG", "").strip()
    repository = os.environ.get("GITHUB_REPOSITORY", "").strip()
    if not tag or not repository:
        return None
    try:
        info = release_info(tag, repository)
    except Exception as error:  # noqa: BLE001 - absence of proof is not proof
        print(f"check_release_assets: draft lookup failed for {tag}: {error}", file=sys.stderr)
        return None
    if not info or not info.get("isDraft"):
        return None
    return {
        github_asset_name(str(asset.get("name") or ""))
        for asset in info.get("assets") or []
    }


def successful_pair_outputs(
    reports: dict[tuple[str, str], dict],
) -> dict[tuple[str, str], set[str]]:
    """(app, source) -> canonical output APK asset names, success only."""
    outputs: dict[tuple[str, str], set[str]] = {}
    for pair, payload in reports.items():
        if str(payload.get("status") or "") != "success":
            continue
        if (
            payload.get("lifecycle_status") == "success_partial"
            or payload.get("fully_applied") is False
        ):
            continue
        names = {
            github_asset_name(Path(item).name)
            for item in payload.get("output_apks") or []
            if isinstance(item, str) and item
        }
        if names:
            outputs[pair] = names
    return outputs


def downgrade_upload_incomplete_reports(
    pairs: set[tuple[str, str]],
    report_root: Path = REPORT_ROOT,
) -> None:
    """Rewrite upload-incomplete pairs' reports to status=failure.

    The build succeeded but its APK never reached the draft, so the
    pair must not be recorded downstream (metadata, persist state)
    as a shipped success.  The original outcome stays visible via
    error_category=upload_incomplete.
    """
    if not report_root.is_dir():
        return
    for path in sorted(report_root.glob("*.json")):
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(payload, dict):
            continue
        pair = (str(payload.get("app_name") or ""), str(payload.get("source") or ""))
        if pair not in pairs:
            continue
        payload["status"] = "failure"
        payload["error_category"] = "upload_incomplete"
        path.write_text(
            json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )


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
        if published_release_exists():
            # Resume (audit A-C4): the release for this tag is
            # already published; finalization's remaining work is
            # the resume path inside create_release, not a rebuild.
            print(
                "Release is already published; routing to the "
                "resume path in create_release."
            )
            write_output("skip_release", "false")
            write_output("resumed", "true")
            return 0
        print("::error::No APK artifacts were produced. Refusing to report a successful release job.")
        write_output("skip_release", "true")
        return 1

    expected = expected_output_apks()
    stripped_recovery = False
    if not expected:
        # HQ-H-33 recovery: no build reports survived collect, but
        # if the draft was already stripped by an earlier
        # finalization attempt, its SHA256SUMS is the expected set
        # and validation proceeds against it instead of failing
        # closed on the missing reports below.
        stripped = stripped_draft_expected_apks()
        if stripped:
            print(
                "Recovering from a stripped draft: validating "
                "release-apks against the draft's SHA256SUMS "
                f"({len(stripped)} APK(s)) instead of build reports."
            )
            expected = stripped
            stripped_recovery = True
    matrix = expected_matrix()
    reports, corrupt_reports = load_build_reports(REPORT_ROOT)
    if corrupt_reports:
        # A build report that cannot be read or attributed is a
        # failed validation, not a skipped file (C4-04): its pair's
        # outcome is unknown, so no set comparison below can be
        # trusted to notice what the pair produced or lost.
        print(
            "::error::Build report(s) could not be read or "
            "attributed to an (app, source) pair: "
            + ", ".join(corrupt_reports)
        )
        write_output("skip_release", "true")
        return 1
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

    # Enumerate the matrix pairs themselves (C4-04): every pair the
    # run was supposed to build must have a build report.  A pair
    # whose report was lost in collect previously vanished from both
    # the expected and the actual set — its APK could be lost with it
    # and every gate stayed green.  (Pairs whose report exists but
    # records failure are legitimate: they built nothing, and any APK
    # claiming their name is caught by the unexpected check below.)
    matrix_pairs = {
        (str(item.get("app_name") or ""), str(item.get("source") or ""))
        for item in matrix
        if isinstance(item, dict)
    }
    # Audit M-1: a pair whose DOWNLOAD failed is a known, recorded
    # outcome — its leg exits before the build steps, so it produces
    # a download-status record but no build report by design.  Count
    # it as reported; the loud failure is reserved for pairs whose
    # download succeeded (or whose outcome is recorded nowhere),
    # which is the report-lost-in-collect case C4-04 targets.
    download_records = load_download_records()
    unreported = sorted(
        f"{app} ({source})"
        for app, source in matrix_pairs
        if app
        and source
        and not stripped_recovery
        and (app, source) not in reports
        and download_records.get((app, source), "success") == "success"
    )
    if unreported:
        print(
            "::error::No build report was collected for "
            f"{len(unreported)} EXPECTED_MATRIX pair(s): "
            + ", ".join(unreported)
            + ". Refusing to validate a release whose build outcomes "
            "are partially unknown."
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
        if missing and not stripped_recovery:
            # An APK absent from the draft as well means its upload
            # leg never completed (cancelled/timed out after the
            # status bundle uploaded): exclude that leg loudly and
            # publish the rest, instead of refusing the whole
            # release (2026-12-11 front run 48649207823: three legs
            # lost to the Archive Job Logs timeout).  An APK that
            # IS on the draft but missing here was lost by collect
            # and stays fail-closed, as does any leg only partially
            # uploaded, and any case where the draft cannot be
            # inspected to prove which happened.
            draft_names = draft_asset_names()
            lost_in_collect = (
                sorted(set(missing) & draft_names)
                if draft_names is not None
                else missing
            )
            if lost_in_collect:
                print(
                    "::error::APK(s) recorded as built successfully are "
                    "missing from release-apks: " + ", ".join(missing)
                )
                write_output("skip_release", "true")
                return 1
            pair_outputs = successful_pair_outputs(reports)
            incomplete_pairs = {
                pair
                for pair, names in pair_outputs.items()
                if names & set(missing)
            }
            partial_pairs = sorted(
                f"{app} ({source})"
                for app, source in incomplete_pairs
                if pair_outputs[(app, source)] & actual_assets
            )
            if partial_pairs:
                print(
                    "::error::Build leg(s) only partially uploaded; "
                    "refusing to ship a partial leg: "
                    + ", ".join(partial_pairs)
                )
                write_output("skip_release", "true")
                return 1
            downgrade_upload_incomplete_reports(incomplete_pairs)
            excluded = sorted(
                f"{app} ({source})" for app, source in incomplete_pairs
            )
            print(
                "::warning::Upload-incomplete leg(s) excluded from "
                "this release (built successfully but the APK never "
                "reached the draft; re-run them): "
                + ", ".join(excluded)
                + " — missing APK(s): "
                + ", ".join(missing)
            )
            summary = os.getenv("GITHUB_STEP_SUMMARY")
            if summary:
                with Path(summary).open("a", encoding="utf-8") as handle:
                    handle.write(
                        "## Upload-incomplete legs excluded\n\n"
                        "These legs built successfully but their APK "
                        "upload never completed, so they are NOT in "
                        "this release and must be re-run:\n\n"
                        + "".join(f"- {pair}\n" for pair in excluded)
                    )
            write_output(
                "upload_incomplete_pairs", ",".join(excluded)
            )
            expected_assets -= set(missing)
        elif missing:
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
