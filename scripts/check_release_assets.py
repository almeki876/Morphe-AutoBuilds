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
    from scripts.draft_release import (
        derive_expected_pairs,
        download_asset,
        final_apk_pair,
        github_asset_name,
        list_asset_names,
        release_info,
    )
except ImportError:  # plain-script run
    from draft_release import (  # type: ignore[no-redef]
        derive_expected_pairs,
        download_asset,
        final_apk_pair,
        github_asset_name,
        list_asset_names,
        release_info,
    )


REPORT_ROOT = Path("build-results")
DOWNLOAD_ROOT = Path("download-results")
RELEASE_DIR = Path("release-apks")
# Explicit excluded-pair hand-off to state persistence (PDCA
# P-02): a JSON list of {"app_name", "source"} objects, the exact
# format save_successful_state.excluded_pairs() reads from the
# persist snapshot (persist-inputs/excluded-pairs.json).
# create_release.snapshot_persist_inputs copies/merges this file
# into the snapshot; the persist job's receiver fails closed on
# a present-but-corrupt hand-off.
EXCLUDED_PAIRS_PATH = Path("excluded-pairs.json")


def write_excluded_pairs(pairs: set[tuple[str, str]]) -> None:
    """Write the excluded-pair hand-off for persist (PDCA P-02).

    This check is the only step that can name every excluded
    leg -- unreported and corrupt-report legs included, whose
    txt/report records may both be missing from the persist
    snapshot, so persist cannot always derive them itself.
    Without the hand-off such a leg's source tag and APK anchor
    advanced and it vanished from update detection.  The file
    is written even when empty: an explicit empty list is proof
    that nothing was excluded, distinct from no hand-off.
    """
    payload = [
        {"app_name": app, "source": source}
        for app, source in sorted(pairs)
    ]
    EXCLUDED_PAIRS_PATH.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    if payload:
        print(
            "Excluded-pair hand-off for state persistence: "
            + ", ".join(
                f"{item['app_name']} ({item['source']})"
                for item in payload
            )
        )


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
        if not payload.get("app_name") or not payload.get("source"):
            continue  # unattributed report proves nothing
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
    # Cross-checked paginated listing, not the capped release view:
    # past the view cap, present assets looked absent and collect
    # losses were misread as upload-incomplete legs.
    try:
        return {
            github_asset_name(name)
            for name in list_asset_names(tag, repository)
        }
    except Exception as error:  # noqa: BLE001 - fall back to view
        print(f"check_release_assets: draft listing failed for {tag}: {error}", file=sys.stderr)
    assets = info.get("assets") or []
    if len(assets) >= 100:
        return None  # view may be truncated; cannot prove
    return {
        github_asset_name(str(asset.get("name") or ""))
        for asset in assets
        if asset.get("state") in (None, "uploaded")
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


def _prune_release_apks(names: set[str]) -> list[str]:
    """Remove named APKs from release-apks (excluded legs never ship)."""
    removed: list[str] = []
    if not RELEASE_DIR.is_dir():
        return removed
    for path in sorted(RELEASE_DIR.glob("*.apk")):
        if github_asset_name(path.name) in names:
            path.unlink()
            removed.append(path.name)
    return removed


def _try_restore_missing(missing: list[str]) -> list[str]:
    """Re-download collect-lost APKs from the draft; return still-missing."""
    tag = os.environ.get("RELEASE_TAG", "").strip()
    repository = os.environ.get("GITHUB_REPOSITORY", "").strip()
    if not tag or not repository:
        return missing
    still: list[str] = []
    for name in missing:
        try:
            RELEASE_DIR.mkdir(parents=True, exist_ok=True)
            download_asset(tag, repository, name, RELEASE_DIR / name)
            print(f"Restored collect-lost APK from draft: {name}")
        except Exception as error:  # noqa: BLE001 - exclude leg instead
            print(
                f"::warning::Could not restore {name} from draft "
                f"({error}); its leg will be excluded."
            )
            still.append(name)
    return still


def main() -> int:
    """Exclude broken legs loudly; publish the rest (さき 2026-12-11).

    Fundamental rule: no single leg, report, or collect anomaly may
    refuse the whole release.  A pair whose outcome cannot be proven
    (corrupt/lost report, missing or partial APKs, unreported) is
    excluded, named in the ``excluded_pairs`` output for the issue
    step, and its APKs are pruned so they cannot ship.  Identity
    stays fail-closed per leg: an APK with no successful report
    behind it is pruned, never shipped.  The only whole-release
    stops left are "nothing publishable remains" (clean skip) and
    the already-published resume route.
    """
    excluded: list[str] = []
    excluded_pair_set: set[tuple[str, str]] = set()
    apks = sorted(path.name for path in RELEASE_DIR.glob("*.apk"))
    print(f"Total APKs built: {len(apks)}")
    if not apks:
        if published_release_exists():
            print(
                "Release is already published; routing to the "
                "resume path in create_release."
            )
            write_output("skip_release", "false")
            write_output("resumed", "true")
            return 0
        print(
            "::warning::No APK artifacts were produced; skipping "
            "this release cleanly instead of failing the job."
        )
        write_output("skip_release", "true")
        write_output("excluded_pairs", "all legs (no APKs collected)")
        return 0

    expected = expected_output_apks()
    stripped_recovery = False
    if not expected:
        stripped = stripped_draft_expected_apks()
        if stripped:
            print(
                "Recovering from a stripped draft: validating "
                "release-apks against the draft's SHA256SUMS "
                f"({len(stripped)} APK(s)) instead of build reports."
            )
            expected = stripped
            stripped_recovery = True
    try:
        matrix = expected_matrix()
    except (ValueError, json.JSONDecodeError) as error:
        print(f"::warning::EXPECTED_MATRIX unusable ({error}); "
              "validating against build reports only.")
        matrix = None
    reports, corrupt_reports = load_build_reports(REPORT_ROOT)
    if corrupt_reports:
        # Exclude, don't refuse: the corrupt report's pair surfaces
        # as unreported below and is excluded; any APK claiming its
        # name is pruned as unexpected (no proven report behind it).
        print(
            "::warning::Build report(s) could not be read or "
            "attributed; their leg(s) are excluded: "
            + ", ".join(corrupt_reports)
        )
        excluded.extend(f"corrupt report {name}" for name in corrupt_reports)
    if not matrix and os.environ.get("MORPHE_RESUME_DRAFT") == "1":
        # PDCA P-08: resume has no prepare-matrix job, so
        # EXPECTED_MATRIX is unset and the VirusTotal gate's
        # fail-closed matrix union was inactive -- a pair whose
        # build report was missing was never evaluated.  Derive
        # the expected set from the draft's own records (transfer
        # asset names, collected reports/records/manifests) and
        # hand it to every later step of this job via GITHUB_ENV,
        # so the notes and create-release steps gate against the
        # same set this check validated.  No derivable set means
        # no pair evidence at all: fail closed instead of
        # publishing with the union inactive.
        derived = derive_expected_pairs(
            draft_asset_names() or set(), Path(".")
        )
        if not derived:
            print(
                "::error::Resume cannot derive an expected "
                "(app, source) set from this draft's records, so "
                "the VirusTotal gate's fail-closed matrix union "
                "cannot be activated; refusing to publish. "
                "Rebuild in a normal run instead of resuming "
                "this draft."
            )
            write_output("skip_release", "true")
            write_output(
                "excluded_pairs",
                "all legs (resume expected set could not be "
                "derived from the draft; rebuild required)",
            )
            return 0
        # Source tags recorded on the draft by the original run:
        # hand them to the notes step so details render against
        # the tags actually built, not current last-tags.json.
        source_tags_path = Path("source-tags.json")
        if source_tags_path.is_file() and not os.environ.get(
            "SOURCE_TAGS_JSON"
        ):
            try:
                recorded_tags = json.loads(
                    source_tags_path.read_text(encoding="utf-8")
                )
            except (OSError, ValueError):
                recorded_tags = None
            if isinstance(recorded_tags, dict) and recorded_tags:
                encoded_tags = json.dumps(recorded_tags)
                os.environ["SOURCE_TAGS_JSON"] = encoded_tags
                github_env = os.getenv("GITHUB_ENV")
                if github_env:
                    with Path(github_env).open(
                        "a", encoding="utf-8"
                    ) as handle:
                        handle.write(
                            f"SOURCE_TAGS_JSON={encoded_tags}\n"
                        )
                print(
                    "Resume: restored recorded source tags from "
                    "the draft for notes generation."
                )
        matrix = [
            {"app_name": app, "source": source}
            for app, source in derived
        ]
        encoded = json.dumps(matrix)
        os.environ["EXPECTED_MATRIX"] = encoded
        github_env = os.getenv("GITHUB_ENV")
        if github_env:
            with Path(github_env).open("a", encoding="utf-8") as handle:
                handle.write(f"EXPECTED_MATRIX={encoded}\n")
        print(
            "Resume: derived the expected (app, source) set from "
            f"the draft's records ({len(matrix)} pair(s)); the "
            "VirusTotal gate's fail-closed matrix union is active."
        )
    if not matrix:
        print(
            "::warning::EXPECTED_MATRIX is not set; validating "
            "release assets against build reports only."
        )
    if (
        os.environ.get("MORPHE_RESUME_DRAFT") == "1"
        and not expected
        and not stripped_recovery
        and not reports
    ):
        # PDCA P-25: APKs were collected but no build report
        # proves any of them.  On a resumed draft that is the
        # pre-build-status-bundle shape (or build-status uploads
        # that never landed): name it, so the operator rebuilds
        # instead of retrying a resume that cannot succeed.
        reason = (
            "all legs (no build-status records on this draft; "
            "it predates the build-status bundle upload or its "
            "build-status uploads never landed, so no APK can "
            "be attributed -- rebuild required, do not retry "
            "the resume)"
        )
        print(f"::error::Resume collected APKs but {reason}.")
        excluded.append(reason)
    if matrix and not expected and not stripped_recovery:
        print(
            "::warning::No successful build reports were found; "
            "no APK can be proven, so none will ship."
        )

    matrix_pairs = {
        (str(item.get("app_name") or ""), str(item.get("source") or ""))
        for item in (matrix or [])
        if isinstance(item, dict)
    }
    download_records = load_download_records()
    unreported = sorted(
        (app, source)
        for app, source in matrix_pairs
        if app
        and source
        and not stripped_recovery
        and (app, source) not in reports
        and download_records.get((app, source), "success") == "success"
    )
    if unreported:
        names = [f"{app} ({source})" for app, source in unreported]
        print(
            "::warning::No build report was collected for "
            f"{len(names)} pair(s); excluding them and publishing "
            "the rest: " + ", ".join(names)
        )
        excluded.extend(names)
        excluded_pair_set.update(unreported)
    # Corrupt reports whose pair is in the expected set are
    # excluded legs too, even when a download-failure record
    # kept them out of the unreported list above (PDCA P-02).
    for report_name in corrupt_reports:
        stem = Path(report_name).stem
        for app, source in matrix_pairs:
            if stem == f"{app}-{source}":
                excluded_pair_set.add((app, source))

    expected_assets = {github_asset_name(name) for name in expected}
    actual_assets = {github_asset_name(name) for name in apks}
    missing = sorted(expected_assets - actual_assets)
    if missing:
        # First try to heal collect losses from the draft itself.
        draft_names = draft_asset_names()
        on_draft = (
            [name for name in missing if name in draft_names]
            if draft_names is not None
            else []
        )
        if on_draft:
            still = _try_restore_missing(on_draft)
            restored = set(on_draft) - set(still)
            if restored:
                actual_assets |= restored
                missing = sorted(set(missing) - restored)
        if missing:
            # Upload-incomplete, partial, collect-lost-unrestorable,
            # or unprovable: exclude the owning legs, prune any of
            # their APKs that did arrive (never ship a partial leg),
            # downgrade their reports, publish the rest.
            pair_outputs = successful_pair_outputs(reports)
            incomplete_pairs = {
                pair
                for pair, names in pair_outputs.items()
                if names & set(missing)
            }
            prune_names: set[str] = set()
            for pair in incomplete_pairs:
                prune_names |= pair_outputs[pair] & actual_assets
            removed = _prune_release_apks(prune_names)
            if removed:
                print(
                    "::warning::Pruned partial-leg APK(s) so no "
                    "partial leg ships: " + ", ".join(removed)
                )
                actual_assets -= prune_names
            downgrade_upload_incomplete_reports(incomplete_pairs)
            names = sorted(
                f"{app} ({source})" for app, source in incomplete_pairs
            )
            if not names:
                names = [f"missing APK {name}" for name in missing]
            print(
                "::warning::Leg(s) excluded from this release "
                "(APK missing/partial/unprovable; re-run them): "
                + ", ".join(names)
                + " — missing APK(s): "
                + ", ".join(missing)
            )
            excluded.extend(names)
            excluded_pair_set.update(incomplete_pairs)
            write_output("upload_incomplete_pairs", ",".join(names))
            expected_assets -= set(missing)
            expected_assets -= prune_names

    unexpected = sorted(actual_assets - expected_assets)
    if unexpected:
        # No successful report behind it: prune, never ship, but do
        # not refuse the proven rest of the release.
        removed = _prune_release_apks(set(unexpected))
        print(
            "::warning::APK(s) with no successful build report "
            "pruned from this release: " + ", ".join(removed or unexpected)
        )
        excluded.extend(f"unproven APK {name}" for name in unexpected)
        for name in unexpected:
            pair = final_apk_pair(name)
            if pair is not None:
                excluded_pair_set.add(pair)
        actual_assets -= set(unexpected)

    # PDCA P-02: hand the exact excluded set to state
    # persistence (see write_excluded_pairs).  Written on every
    # path that reached asset validation, empty list included.
    write_excluded_pairs(excluded_pair_set)
    remaining = sorted(path.name for path in RELEASE_DIR.glob("*.apk"))
    if excluded:
        write_output("excluded_pairs", ",".join(sorted(set(excluded))))
        summary = os.getenv("GITHUB_STEP_SUMMARY")
        if summary:
            with Path(summary).open("a", encoding="utf-8") as handle:
                handle.write(
                    "## Legs excluded from this release\n\n"
                    "These legs are NOT in this release and must be "
                    "re-run:\n\n"
                    + "".join(
                        f"- {pair}\n" for pair in sorted(set(excluded))
                    )
                )
    if not remaining:
        print(
            "::warning::No publishable APKs remain after exclusions; "
            "skipping this release cleanly."
        )
        write_output("skip_release", "true")
        return 0
    write_output("skip_release", "false")
    try:
        subprocess.run(
            [sys.executable, "-m", "scripts.release_metadata"],
            check=True,
            timeout=120,
        )
    except Exception as error:  # noqa: BLE001 - notes metadata only
        print(f"::warning::release_metadata failed ({error}); "
              "publishing without it.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
