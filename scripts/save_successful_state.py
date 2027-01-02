"""Persist upstream state only after the complete build and release succeeds.

This successful-state job runs only after the integrated GitHub Release has
been created.  Keep the direct-download catalog in the same transaction so it
cannot lag behind a successful Release because a secondary workflow failed to
trigger.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
from urllib.request import Request, urlopen


REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
if str(REPOSITORY_ROOT) not in sys.path:
    sys.path.insert(0, str(REPOSITORY_ROOT))

from scripts.resume_forbidden_tags import (  # noqa: E402
    assert_tag_may_fold,
)

STATE_FILE = Path("last-tags.json")
PROVIDER_HEALTH_FILE = Path("provider-health-state.json")
DIRECT_DOWNLOAD_FILE = Path("Morphe-AutoBuilds-Direct-Download.md")
DIRECT_DOWNLOAD_JA_FILE = Path("Morphe-AutoBuilds-Direct-Download.ja.md")
OBTAINIUM_FILE = Path("Morphe-AutoBuilds-Obtainium.md")
OBTAINIUM_IMPORT_FILE = Path("obtainium-apps.json")
OBTAINIUM_IMPORT_DIR = Path("obtainium")
OBTAINIUM_MIGRATIONS_FILE = Path("obtainium-migrations.json")
APP_STATUS_FILE = Path("Morphe-AutoBuilds-App-Status.md")
APP_STATUS_JA_FILE = Path("Morphe-AutoBuilds-App-Status.ja.md")
BUILD_RESULTS_DIR = Path("build-results")
VERSION_CODE_FLOORS_FILE = Path("version-code-floors.json")
VT_USAGE_LEDGER_FILE = Path("virustotal-api-usage.json")
SIGNER_REGISTRY_FILE = Path("signer-observations.json")
# Committed-state files the create-release job updated and handed
# over via persist-inputs.  The publish loop below resets the tree
# to origin/main, which used to wipe the unpacked copies before
# any commit step could see them (2027-01-01: the VT ledger fold
# of +46 and 10 signer first-observations were silently lost and
# persist reported "State already current").
COMMITTED_STATE_HANDOFF_FILES = (VT_USAGE_LEDGER_FILE, SIGNER_REGISTRY_FILE)
_RECORDED_WITHHELD: set[tuple[str, str]] | None = None
_RECORDED_EXCLUDED: set[tuple[str, str]] | None = None
_MISSING = object()
def _github_headers() -> dict[str, str]:
    return {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {os.environ.get('GITHUB_TOKEN', '')}",
        "User-Agent": "Morphe-AutoBuilds",
    }


def _release_history(repository: str | None = None) -> list[dict]:
    """Fetch all public Releases used by the direct-download catalog.

    Pagination matters because the catalog intentionally keeps the newest known
    APK for every configured app/source/architecture, even when that APK comes
    from an older Release than the one just published.
    """
    repository = (repository or os.environ.get("GITHUB_REPOSITORY", "")).strip()
    if not repository:
        raise RuntimeError("GITHUB_REPOSITORY is required to refresh direct downloads")

    releases: list[dict] = []
    page = 1
    while True:
        request = Request(
            f"https://api.github.com/repos/{repository}/releases?per_page=100&page={page}",
            headers=_github_headers(),
        )
        with urlopen(request, timeout=30) as response:
            batch = json.load(response)
        if not isinstance(batch, list):
            raise RuntimeError("GitHub releases API returned a non-list payload")
        releases.extend(item for item in batch if isinstance(item, dict))
        if len(batch) < 100:
            break
        page += 1
    return releases


def _refresh_direct_download_catalog(
    path: Path = DIRECT_DOWNLOAD_FILE,
    japanese_path: Path | None = None,
) -> None:
    """Regenerate both language catalogs from Releases that already exist on GitHub."""
    from scripts.generate_direct_download_md import render

    releases = _release_history()
    # PDCA P-91: an empty (or all-draft) release list must never
    # overwrite the catalogs with an empty one in the same
    # transaction.  The API failing raises already; this covers
    # the narrow "successfully returned nothing" shape.
    if not any(not item.get("draft") for item in releases):
        raise RuntimeError(
            "Refusing to refresh direct-download catalogs: the "
            "releases API returned no published releases."
        )
    if japanese_path is None:
        japanese_path = (
            DIRECT_DOWNLOAD_JA_FILE
            if path == DIRECT_DOWNLOAD_FILE
            else path.with_name(f"{path.stem}.ja{path.suffix}")
        )
    from src.atomic_write import write_text_atomic
    write_text_atomic(path, render(releases, language="en"))
    write_text_atomic(japanese_path, render(releases, language="ja"))
    newest = next((item for item in releases if not item.get("draft")), None)
    newest_tag = str((newest or {}).get("tag_name") or "unknown")
    print(f"Refreshed English and Japanese direct-download catalogs (newest={newest_tag}).")
    return releases


def _refresh_obtainium_catalog(
    path: Path = OBTAINIUM_FILE, releases: list[dict] | None = None
) -> None:
    """Regenerate the Obtainium catalog from the patch configuration.

    Existing buttons keep their name, id and position; buttons are added
    or removed so the catalog always covers exactly the configured
    app/source targets.  The bulk-import JSON files are rendered from
    the same button payloads in the same pass, so the one-tap import
    can never drift from the button catalog.
    """
    from scripts.generate_obtainium_md import render_import_files

    existing = path.read_text(encoding="utf-8") if path.is_file() else None
    # The release history (when the caller fetched it) lets the
    # generator detect source replacements in the same transaction
    # that publishes them, so obtainium-migrations.json and the
    # catalog's migration table never lag the release that broke
    # existing device registrations.
    files = render_import_files(existing, output_name=path.name, releases=releases)
    for relative, content in files.items():
        destination = path.parent / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        from src.atomic_write import write_text_atomic
        write_text_atomic(destination, content)
    print("Refreshed Obtainium / ObtainX catalog and bulk-import JSON.")


def _refresh_app_status_catalog() -> None:
    """Regenerate the per-app status pages (W3-13) in the same pass.

    The pages render from the just-merged state file and the
    committed release-details archive, so they advance in the same
    transaction as the catalogs instead of lagging a workflow behind.
    """
    from scripts.generate_app_status_md import render_files

    from src.atomic_write import write_text_atomic
    for relative, content in render_files().items():
        write_text_atomic(Path(relative), content)
    print("Refreshed per-app status pages.")


# Files that can sit in the build-results tree without being a
# per-leg build report.  Everything else ending in .json is expected
# to be one leg's report in the real layout
# ``build-results/{app}-{source}.json`` (record_build_status.py
# writes ``build-status/{app}-{source}.json``; the collect steps and
# the persist snapshot flatten it into build-results/).
_NON_REPORT_JSON = {"virustotal_exclusions.json", "excluded-pairs.json", "manifest.json"}


def _report_is_publishable(report: dict) -> bool:
    """Whether a build report describes a leg that may ship.

    ``status`` alone is not enough: a success_partial /
    not-fully-applied build keeps ``status == "success"`` in older
    reports (record_build_status now downgrades it, the guard here
    covers reports recorded before that fix), and such a leg is
    withheld by the upload gate, so it never reaches the release.
    """
    return (
        report.get("status") == "success"
        and report.get("lifecycle_status") != "success_partial"
        and report.get("fully_applied") is not False
    )


def _build_reports(
    root: Path = BUILD_RESULTS_DIR,
) -> tuple[dict[tuple[str, str], list[dict]], list[Path]]:
    """Per-leg build reports in the real flat layout, plus corrupt files.

    Returns ``({(app, source): [report, ...]}, [corrupt paths])``.
    A pair can carry more than one report only through a collect
    anomaly; callers must treat any non-publishable report for a
    pair as excluding that pair (fail closed per leg).
    """
    reports: dict[tuple[str, str], list[dict]] = {}
    corrupt: list[Path] = []
    if not root.is_dir():
        return reports, corrupt
    for report_path in sorted(root.rglob("*.json")):
        if report_path.name in _NON_REPORT_JSON:
            continue
        try:
            report = json.loads(report_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as error:
            print(
                f"::warning::Build report {report_path} is unreadable "
                f"({error}); its leg is treated as excluded."
            )
            corrupt.append(report_path)
            continue
        if not isinstance(report, dict):
            print(
                f"::warning::Build report {report_path} is not a JSON "
                "object; its leg is treated as excluded."
            )
            corrupt.append(report_path)
            continue
        app = str(report.get("app_name") or "")
        source = str(report.get("source") or "")
        if not app or not source:
            # Not attributable to a leg: it proves nothing about any
            # pair, and check_release_assets excludes such a leg.
            print(
                f"::warning::Build report {report_path} has no "
                "app_name/source; its leg is treated as excluded."
            )
            corrupt.append(report_path)
            continue
        reports.setdefault((app, source), []).append(report)
    return reports, corrupt


def _explicit_excluded_pairs(
    root: Path = BUILD_RESULTS_DIR,
) -> set[tuple[str, str]]:
    """Excluded pairs handed to persist explicitly, if a producer wrote them.

    The release gate knows the exact excluded set (unreported and
    corrupt legs included, which the snapshot alone cannot always
    name).  It can pass that set as ``EXCLUDED_PAIRS_JSON`` or as an
    ``excluded-pairs.json`` in the persist snapshot: a JSON list of
    ``{"app_name": ..., "source": ...}`` objects (``[app, source]``
    pairs are also accepted).  A present-but-unreadable hand-off is
    corruption and fails closed instead of reading as "no
    exclusions" (PDCA P-02).
    """
    raw = os.getenv("EXCLUDED_PAIRS_JSON", "").strip()
    origin = "EXCLUDED_PAIRS_JSON"
    if not raw:
        for candidate in (
            Path("persist-inputs") / "excluded-pairs.json",
            root / "excluded-pairs.json",
        ):
            if candidate.is_file():
                raw = candidate.read_text(encoding="utf-8")
                origin = str(candidate)
                break
    if not raw:
        return set()
    try:
        items = json.loads(raw)
    except ValueError as error:
        raise RuntimeError(
            f"{origin} is corrupt ({error}); refusing to advance "
            "state without the excluded-leg set."
        ) from error
    if not isinstance(items, list):
        raise RuntimeError(
            f"{origin} must be a JSON list of excluded pairs; "
            "refusing to advance state without the excluded-leg set."
        )
    pairs: set[tuple[str, str]] = set()
    for item in items:
        if isinstance(item, dict):
            app = str(item.get("app_name") or item.get("app") or "")
            source = str(item.get("source") or "")
        elif isinstance(item, (list, tuple)) and len(item) == 2:
            app, source = str(item[0]), str(item[1])
        else:
            raise RuntimeError(
                f"{origin} contains a malformed excluded pair "
                f"{item!r}; refusing to advance state."
            )
        if not app or not source:
            raise RuntimeError(
                f"{origin} contains an excluded pair without "
                f"app/source ({item!r}); refusing to advance state."
            )
        pairs.add((app, source))
    return pairs


def excluded_pairs(
    root: Path = BUILD_RESULTS_DIR,
) -> set[tuple[str, str]]:
    """(app, source) pairs that did not ship in this release.

    The release gate excludes a leg by downgrading its report JSON
    to ``status=failure`` (upload-incomplete), by pruning a partial
    leg, or because its report is corrupt/unreported — while the
    leg's ``*-build.txt`` still says success.  Persist used to read
    only the txt files, so an excluded leg's source tag and APK
    anchor advanced and the leg vanished from update detection
    (PDCA P-02).  The report JSONs in the persist snapshot are the
    gate's own record, so the excluded set is derived from them:
    any pair with a non-publishable report, a txt-success pair with
    no publishable report while other reports exist, a corrupt
    report attributable to a txt pair, plus any explicit hand-off.
    """
    reports, corrupt = _build_reports(root)
    excluded = _explicit_excluded_pairs(root)
    for pair, pair_reports in reports.items():
        if not all(_report_is_publishable(report) for report in pair_reports):
            excluded.add(pair)
    txt_pairs: set[tuple[str, str]] = set()
    if root.is_dir():
        for path in root.rglob("*-build.txt"):
            fields = _read_status_fields(path)
            app, source = fields.get("app", ""), fields.get("source", "")
            if not app or not source:
                continue
            txt_pairs.add((app, source))
            if fields.get("status", "").casefold() != "success":
                continue
            pair_reports = reports.get((app, source))
            if pair_reports is None and reports:
                # Other legs' reports arrived but this leg's did
                # not: the gate excluded it as unreported/corrupt.
                # (With no reports at all the txt files are the
                # only record a local/manual run has; the gated
                # flow never reaches persist in that state because
                # check_release_assets skips the release.)
                excluded.add((app, source))
    for path in corrupt:
        for app, source in txt_pairs:
            if path.stem == f"{app}-{source}":
                excluded.add((app, source))
    return excluded


def _published_version_codes(
    reports: dict[tuple[str, str], list[dict]],
    blocked: set[tuple[str, str]],
) -> dict[str, int]:
    """Highest shipped output versionCode per package from reports."""
    from src.version_code_floor import is_valid_version_code

    published: dict[str, int] = {}
    unusable: list[str] = []
    for pair, pair_reports in sorted(reports.items()):
        if pair in blocked:
            continue
        for report in pair_reports:
            if not _report_is_publishable(report):
                continue
            package = report.get("output_package")
            code = report.get("output_version_code")
            if not (isinstance(package, str) and package.strip()):
                # Reports recorded before output identity was added
                # (pre-2026.12.13) legitimately lack it; aggregate
                # instead of warning per report.
                unusable.append(f"{pair[0]} ({pair[1]}): no output_package")
                continue
            if not is_valid_version_code(code):
                unusable.append(
                    f"{pair[0]} ({pair[1]}): invalid "
                    f"output_version_code {code!r}"
                )
                continue
            published[package] = max(published.get(package, 0), code)
    if unusable:
        print(
            f"::warning::{len(unusable)} successful report(s) carry "
            "no usable output identity; their versionCode floors "
            "cannot advance from these reports: "
            + ", ".join(sorted(set(unusable))[:10])
            + (" ..." if len(set(unusable)) > 10 else "")
        )
    return published


def _write_floors(path: Path, floors: dict[str, int]) -> None:
    from src.atomic_write import write_text_atomic

    write_text_atomic(
        path, json.dumps(dict(sorted(floors.items())), indent=2) + "\n"
    )


def _advance_version_code_floors(
    root: Path = BUILD_RESULTS_DIR,
    path: Path = VERSION_CODE_FLOORS_FILE,
    withheld: set[tuple[str, str]] | None = None,
    excluded: set[tuple[str, str]] | None = None,
) -> bool:
    """Record published versionCodes as per-package floors.

    The build gate raises any APK below its package's historical
    maximum; that maximum must advance with every publication or a
    later older-base build could still regress below what users
    already installed.  Only legs that actually shipped count:
    successful, fully applied, not VirusTotal-withheld and not
    excluded by the release gate.  Reports are read from the real
    flat layout ``build-results/{app}-{source}.json`` — the old
    ``build-results/**/build-report.json`` search matched nothing
    the pipeline produces, so the registry never advanced after
    seeding (PDCA P-01).
    """
    from src.version_code_floor import load_floors, merge_floors

    # The publish loop resets the tree to origin/main before calling
    # this, which restores the committed (stale) exclusions file;
    # withheld_pairs() rightly refuses it. main() records the real
    # withheld/excluded sets before the reset; use those when present.
    if withheld is None:
        withheld = _RECORDED_WITHHELD
    if withheld is None:
        try:
            withheld = withheld_pairs(root)
        except Exception as error:  # noqa: BLE001 - reported, not advanced
            # Fail closed (PDCA P-01/A-M9): without the gate's
            # decision an unpublished code could enter the registry.
            # Not advancing is recoverable (the next persist, or
            # --repair-floors-from-release-details); advancing a
            # withheld leg's code is not distinguishable afterwards.
            print(
                f"::warning::withheld lookup failed ({error}); "
                "not advancing versionCode floors."
            )
            return False
    if excluded is None:
        excluded = _RECORDED_EXCLUDED
    if excluded is None:
        try:
            excluded = excluded_pairs(root)
        except Exception as error:  # noqa: BLE001 - reported, not advanced
            print(
                f"::warning::excluded-leg lookup failed ({error}); "
                "not advancing versionCode floors."
            )
            return False
    reports, _corrupt = _build_reports(root)
    published = _published_version_codes(reports, withheld | excluded)
    if not published:
        if any(
            _report_is_publishable(report)
            for pair_reports in reports.values()
            for report in pair_reports
        ):
            print(
                "::warning::Successful build reports exist but no "
                "published versionCode could be recorded; the "
                "versionCode floors did not advance."
            )
        return False
    floors = load_floors(path) if path.is_file() else {}
    merged = merge_floors(floors, published)
    if merged == floors:
        return False
    _write_floors(path, merged)
    print(f"Advanced versionCode floors for {len(published)} package(s).")
    return True


def _archive_excluded_pairs(tag_dir: Path, tag: str) -> set[tuple[str, str]]:
    """Excluded pairs recorded inside one release-details tag directory.

    Reads the archived VirusTotal exclusions and, when present, the
    reconcile exclusions.  A present-but-corrupt record raises: the
    caller then skips the whole tag instead of importing a leg that
    may have been excluded (fail-closed, reaudit-2 M-1).
    """
    pairs: set[tuple[str, str]] = set()
    for name in ("virustotal-exclusions.json", "reconcile_exclusions.json"):
        record_path = tag_dir / name
        if not record_path.is_file():
            continue
        payload = json.loads(record_path.read_text(encoding="utf-8"))
        if not isinstance(payload, dict) or not isinstance(
            payload.get("exclusions"), list
        ):
            raise ValueError(f"{record_path} has unexpected shape")
        recorded_tag = str(payload.get("release_tag") or "")
        if recorded_tag and recorded_tag != tag:
            raise ValueError(
                f"{record_path} belongs to {recorded_tag}, not {tag}"
            )
        for item in payload["exclusions"]:
            if not isinstance(item, dict):
                raise ValueError(f"{record_path} holds a malformed exclusion")
            app = str(item.get("app_name") or "")
            source = str(item.get("source") or "")
            if app and source:
                pairs.add((app, source))
    return pairs


def _fetch_reconcile_exclusions(release: dict, tag: str) -> set[tuple[str, str]]:
    """Reconcile-excluded pairs from a published release's assets.

    Reconciliation drops legs after the details archive is committed,
    so an archived report can name a leg that never shipped; its
    exclusion record travels as a release asset instead.  No asset
    means no leg was dropped.  A fetch/parse failure raises and the
    caller skips the tag (fail-closed).
    """
    for asset in release.get("assets") or []:
        if not isinstance(asset, dict):
            continue
        if asset.get("name") != "reconcile_exclusions.json":
            continue
        url = str(asset.get("browser_download_url") or "")
        if not url:
            raise ValueError(
                f"reconcile_exclusions.json asset of {tag} has no URL"
            )
        request = Request(url, headers=_github_headers())
        with urlopen(request, timeout=30) as response:
            payload = json.load(response)
        if not isinstance(payload, dict) or not isinstance(
            payload.get("exclusions"), list
        ):
            raise ValueError(
                f"reconcile_exclusions.json of {tag} has unexpected shape"
            )
        pairs: set[tuple[str, str]] = set()
        for item in payload["exclusions"]:
            if not isinstance(item, dict):
                raise ValueError(
                    f"reconcile_exclusions.json of {tag} is malformed"
                )
            app = str(item.get("app_name") or "")
            source = str(item.get("source") or "")
            if app and source:
                pairs.add((app, source))
        return pairs
    return set()


def repair_floors_from_release_details(
    details_root: Path = Path("release-details"),
    path: Path = VERSION_CODE_FLOORS_FILE,
    published_tags: set[str] | None = None,
    blocked_by_tag: dict[str, set[tuple[str, str]]] | None = None,
) -> bool:
    """Rebuild floors from the committed release-details archive.

    Recovery route for a publication whose persist job failed
    (PDCA P-01/E-M7).  Merging is monotonic, so repair can only
    raise floors -- which is exactly why it must import only legs
    proven to have shipped (reaudit-2 M-1): the archive is
    committed *before* publication, so it also holds unpublished
    tags, and reconciliation can drop a leg whose archived report
    still says Included.  Importing either would raise a floor to
    a versionCode users never received, permanently.

    Proof, per tag that could actually raise a floor (tags already
    covered need none, so the common run makes no API call):

    - the current ``RELEASE_TAG``: the persist job only runs after
      ``published == 'true'``, and its blocked set comes from the
      persist snapshot (explicit excluded pairs + VT withheld);
    - any other tag: a non-draft GitHub Release with that tag,
      with reconcile exclusions read from its assets;
    - ``published_tags``/``blocked_by_tag`` when a caller supplies
      the proof directly (tests).

    Archived VT/reconcile exclusion records inside the tag
    directory block their legs in every case.  A tag whose proof
    or exclusion record cannot be read is skipped with a warning;
    not importing is recoverable next run, importing an unshipped
    code is not.
    """
    from src.version_code_floor import load_floors, merge_floors

    reports_by_tag: dict[str, dict[tuple[str, str], list[dict]]] = {}
    if details_root.is_dir():
        for report_path in sorted(details_root.rglob("build-report.json")):
            relative = report_path.relative_to(details_root)
            if len(relative.parts) < 2:
                continue
            tag = relative.parts[0]
            try:
                report = json.loads(report_path.read_text(encoding="utf-8"))
            except (OSError, ValueError) as error:
                print(
                    f"::warning::Release-details report {report_path} "
                    f"is unreadable ({error}); skipping it."
                )
                continue
            if not isinstance(report, dict):
                continue
            pair = (
                str(report.get("app_name") or ""),
                str(report.get("source") or ""),
            )
            reports_by_tag.setdefault(tag, {}).setdefault(pair, []).append(
                report
            )

    floors = load_floors(path) if path.is_file() else {}
    current_tag = os.getenv("RELEASE_TAG", "").strip()
    releases_by_tag: dict[str, dict] | None = None
    releases_error: Exception | None = None
    published: dict[str, int] = {}
    for tag in sorted(reports_by_tag):
        reports = reports_by_tag[tag]
        # Only a tag that could raise some floor needs proof; the
        # rest are already covered and importing them is a no-op.
        candidates = _published_version_codes(reports, set())
        if not any(
            code > floors.get(package, 0)
            for package, code in candidates.items()
        ):
            continue
        blocked: set[tuple[str, str]] = set()
        if blocked_by_tag is not None:
            blocked |= blocked_by_tag.get(tag, set())
        try:
            blocked |= _archive_excluded_pairs(details_root / tag, tag)
            if published_tags is not None:
                if tag not in published_tags:
                    print(
                        f"::warning::Release-details tag {tag} is not "
                        "proven published; not importing its "
                        "versionCodes into the floors."
                    )
                    continue
            elif (
                tag == current_tag
                and os.getenv("GITHUB_ACTIONS", "").lower() == "true"
            ):
                # Persist-gated proof (see docstring); the blocked
                # set is this run's snapshot decision.  Outside
                # Actions a bare RELEASE_TAG proves nothing, so the
                # tag falls through to the API proof below.
                blocked |= _explicit_excluded_pairs()
                blocked |= withheld_pairs()
            else:
                if releases_by_tag is None:
                    try:
                        releases_by_tag = {
                            str(release.get("tag_name") or ""): release
                            for release in _release_history()
                            if not release.get("draft")
                        }
                    except Exception as error:  # noqa: BLE001 - cached below
                        # One failed lookup must not retry per tag.
                        releases_by_tag = {}
                        releases_error = error
                if releases_error is not None:
                    raise releases_error
                release = releases_by_tag.get(tag)
                if release is None:
                    print(
                        f"::warning::Release-details tag {tag} has no "
                        "published GitHub Release; not importing its "
                        "versionCodes into the floors."
                    )
                    continue
                blocked |= _fetch_reconcile_exclusions(release, tag)
        except Exception as error:  # noqa: BLE001 - skip tag, fail closed
            print(
                f"::warning::Floor repair proof for {tag} failed "
                f"({error}); not importing its versionCodes."
            )
            continue
        for package, code in _published_version_codes(reports, blocked).items():
            published[package] = max(published.get(package, 0), code)

    if not published:
        print("No proven-published versionCodes found in release-details.")
        return False
    merged = merge_floors(floors, published)
    if merged == floors:
        print("VersionCode floors already cover release-details.")
        return False
    _write_floors(path, merged)
    raised = sorted(
        package for package in merged if merged[package] != floors.get(package)
    )
    print(
        "Repaired versionCode floors from release-details for: "
        + ", ".join(f"{package}={merged[package]}" for package in raised)
    )
    return True


def _read_state(path: Path = STATE_FILE) -> dict:
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return {}
    try:
        state = json.loads(text)
    except json.JSONDecodeError as error:
        # A corrupt state file must fail closed: starting from an empty
        # baseline would silently discard every recorded source tag and
        # APK version, then publish that loss as the new state.
        raise RuntimeError(
            f"{path} is corrupt; refusing to persist state from an empty baseline"
        ) from error
    if not isinstance(state, dict):
        # Valid JSON but not an object (``[]``, ``null``, ``123``)
        # is the same corruption with a different shape: reading it
        # as {} would publish the loss of every recorded anchor
        # (PDCA P-32).
        raise RuntimeError(
            f"{path} is corrupt (not a JSON object); refusing to "
            "persist state from an empty baseline"
        )
    return state


def _write_state(state: dict, path: Path = STATE_FILE) -> None:
    # Atomic replace: a crash mid-write must not leave a truncated
    # state file behind (the reader fails closed on corrupt JSON,
    # which would then block every later persist).
    temporary = path.with_name(f".{path.name}.part")
    temporary.write_text(
        json.dumps(state, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    temporary.replace(path)


# Gboard is one chained build identified by its "jason" matrix entry; a failure
# there must keep all integrated patch sources pending (see prepare_matrix.py).
GBOARD_SOURCES = (
    "jason", "adobo", "morning-entree", "rambler-enhancements",
    "gboard-tweaks", "encarnian",
)
MULTI_SOURCE_GROUPS = (GBOARD_SOURCES, ("callmebeyonder", "d3vv3"))
_FAILED_STATUSES = {"failure", "cancelled", "skipped"}


def _read_status_fields(path: Path) -> dict[str, str]:
    fields: dict[str, str] = {}
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return fields
    for line in text.splitlines():
        if not line.strip():
            break  # key=value header ends at the first blank line
        key, separator, value = line.partition("=")
        if separator:
            fields[key.strip()] = value.strip()
    return fields


def build_outcomes(root: Path = BUILD_RESULTS_DIR) -> tuple[set[str], set[str]]:
    """Return ``(failed_sources, failed_apps)`` from per-leg status records.

    State is advanced per source/app instead of all-or-nothing: one broken app
    must not freeze ``last-tags.json`` for every healthy source, because a frozen
    state makes every scheduled check re-detect all sources as "updated" and
    rebuild the whole matrix again.

    A leg the release gate excluded (its report JSON downgraded to
    failure, partial, corrupt or unreported) counts as failed here
    even though its ``*-build.txt`` still says success: it did not
    ship, so its source tag and APK anchor must stay pending for
    the next detection (PDCA P-02).
    """
    failed_sources: set[str] = set()
    failed_apps: set[str] = set()
    if root.is_dir():
        for path in root.rglob("*-build.txt"):
            fields = _read_status_fields(path)
            if fields.get("status", "").casefold() not in _FAILED_STATUSES:
                continue
            if fields.get("source"):
                failed_sources.add(fields["source"])
            if fields.get("app"):
                failed_apps.add(fields["app"])
    for app, source in excluded_pairs(root):
        failed_apps.add(app)
        failed_sources.add(source)
    for group in MULTI_SOURCE_GROUPS:
        if failed_sources & set(group):
            failed_sources |= set(group)
    return failed_sources, failed_apps


def successful_builds(root: Path = BUILD_RESULTS_DIR) -> tuple[set[str], set[str]]:
    """Return sources and apps whose legs shipped successfully.

    A leg counts when its status txt or its build report proves a
    publishable success and it is neither failed nor excluded by
    the release gate (PDCA P-02).  With no reports at all (a local
    txt-only tree) the txt record stands, as before.
    """
    successful_sources: set[str] = set()
    successful_apps: set[str] = set()
    failed_sources, failed_apps = build_outcomes(root)
    excluded = excluded_pairs(root)
    reports, _corrupt = _build_reports(root)
    if root.is_dir():
        for path in root.rglob("*-build.txt"):
            fields = _read_status_fields(path)
            if fields.get("status", "").casefold() != "success":
                continue
            pair = (fields.get("app", ""), fields.get("source", ""))
            if pair in excluded:
                continue
            if reports and pair not in reports:
                continue  # unreported leg: excluded above, belt and braces
            if fields.get("source"):
                successful_sources.add(fields["source"])
            if fields.get("app"):
                successful_apps.add(fields["app"])
    for (app, source), pair_reports in reports.items():
        if (app, source) in excluded:
            continue
        if all(_report_is_publishable(report) for report in pair_reports):
            successful_apps.add(app)
            successful_sources.add(source)

    if "jason" in successful_sources and not failed_sources.intersection(GBOARD_SOURCES):
        successful_sources.update(GBOARD_SOURCES)
    successful_sources.difference_update(failed_sources)
    successful_apps.difference_update(failed_apps)
    return successful_sources, successful_apps


def _recorded_source_release_withdrawn(source: str, recorded: str) -> bool:
    """Host proof that a source's recorded release was withdrawn.

    Reuses check_upstream_sources' release-by-tag probe (404 only);
    an unknown source or any probe failure is ambiguous and returns
    False, so the monotonicity guard below keeps the recorded tag.
    """
    try:
        from scripts import check_upstream_sources

        sources, _failures = (
            check_upstream_sources.iter_sources_with_errors()
        )
        for spec in sources:
            if spec["name"] == source:
                return check_upstream_sources._recorded_release_withdrawn(
                    spec, recorded
                )
    except Exception:
        return False
    return False


def advance_successful_source_tags(
    state: dict,
    resolved_tags: dict,
    successful_sources: set[str],
    failed_sources: set[str],
    recorded_withdrawn=None,
) -> None:
    """Persist only exact patch tags used by successful matrix builds.

    ``recorded_withdrawn(source, recorded)`` may prove the recorded
    release was withdrawn upstream; only then may a successful build
    on an older resolved tag rewind the record (2026-12-29
    #1784/#1787 -- otherwise the dead tag stays recorded and every
    later check re-detects the same withdrawal as an update).
    """
    for source in sorted(successful_sources - failed_sources - {"morphe"}):
        raw_value = resolved_tags.get(source)
        value = str(raw_value or "").strip()
        if value and value not in {"latest", "unknown"} and not value.startswith("{"):
            existing = state.get(source)
            if (
                existing is not None
                and _is_version_like(existing)
                and _is_version_like(value)
                and _monotonic_key(value)
                < _monotonic_key(str(existing))
            ):
                # Audit R7-B-07: a rewound resolved tag (upstream
                # revert, stale SOURCE_TAGS_JSON, pinned manual run)
                # must not silently rewind the recorded anchor —
                # the old tag would resurrect ghost rebuilds and a
                # superseded toolchain fallback.  The one exception
                # is a recorded release proven withdrawn upstream
                # (host 404, re-proved here at persist time): the
                # successful build on the older tag is the new
                # anchor, and keeping the dead tag would re-detect
                # the withdrawal as an update every cycle.
                withdrawn = False
                if recorded_withdrawn is not None:
                    try:
                        withdrawn = bool(
                            recorded_withdrawn(source, str(existing))
                        )
                    except Exception:
                        withdrawn = False
                if not withdrawn:
                    print(
                        f"::warning::Resolved patch tag {value!r} for source "
                        f"{source} is older than the recorded {existing!r}; "
                        "keeping the recorded tag."
                    )
                    continue
                print(
                    f"Recorded patch tag {existing!r} for source "
                    f"{source} was withdrawn upstream (release lookup "
                    f"returned 404); recording the successful build's "
                    f"tag {value!r}."
                )
            state[source] = value
        else:
            print(
                f"::warning::No exact resolved patch tag is available for successful "
                f"source {source}; preserving its previous state."
            )


# Markers that make a version a prerelease of its core version.  A
# prerelease must sort *below* the release with the same core: the old
# key folded every digit run into one tuple, so "2.0.3-rc0" compared
# newer than "2.0.3" and the monotonicity guard below refused to record
# the final release — sd-maid-se and disney-plus were rebuilt forever
# (W1-12/C3-08/C2-13).
_PRERELEASE_MARKERS = (
    "dev",
    "alpha",
    "beta",
    "rc",
    "pre",
    "preview",
    "snapshot",
    "nightly",
)

# Tokens that decorate a version name without changing the version:
# ABI spellings and the word "release".  Their digits must not decide
# the ordering (C2-13: "1.21.0-release-arm64-v8a" outranked "1.21.0"
# purely via the 64/8 in the ABI suffix).  Spellings are the canonical
# underscored forms; separators in the analysed suffix are folded to
# "_" before matching, and matching is on token boundaries only
# (audit m-1: "arm" must not be stripped out of "armageddon").
_VERSION_DECORATIONS = (
    "arm64_v8a",
    "armeabi_v7a",
    "armeabi",
    "arm64",
    "arm",
    "x86_64",
    "x86",
    "release",
)

_PRERELEASE_TOKEN_RE = re.compile(
    r"(?:" + "|".join(_PRERELEASE_MARKERS) + r")\d*"
)


def _clean_suffix_tokens(segment: str) -> list[str]:
    """Tokenise a version suffix on separator boundaries.

    Separators (``-._+`` and whitespace) fold to single boundaries,
    decoration tokens (ABI spellings, "release") are removed when
    they appear as whole tokens, and the remaining tokens keep their
    original order.
    """
    folded = re.sub(r"[-.+]", "_", segment.casefold())
    for token in _VERSION_DECORATIONS:
        folded = re.sub(rf"(?<![a-z0-9]){token}(?![a-z0-9])", " ", folded)
    return [part for part in re.split(r"[_\s]+", folded) if part]


def _suffix_analysis(rest: str) -> tuple[bool, tuple[int, ...]]:
    """Return ``(is_prerelease, suffix_numbers)`` for a version suffix.

    Prerelease detection is token-based (audit m-1): a marker must be
    a whole token (optionally followed by digits), so "rc" inside
    "archive"/"source" and "pre" inside "premium" do not make a
    release a prerelease.  Build metadata after ``+`` still counts
    for prerelease detection — ``26.16.0+rc2-2026.09.08`` IS a
    prerelease of 26.16.0 — but its digits never affect the ordering
    (SemVer build metadata; audit m-2: ``1.2.3+456`` must not outrank
    ``1.2.3``).
    """
    all_tokens = _clean_suffix_tokens(rest)
    main_tokens = _clean_suffix_tokens(rest.split("+", 1)[0])
    is_prerelease = any(
        _PRERELEASE_TOKEN_RE.fullmatch(token) for token in all_tokens
    )
    suffix_numbers = tuple(
        int(digits) for token in main_tokens for digits in re.findall(r"\d+", token)
    )
    return is_prerelease, suffix_numbers


def _pad_core(core: tuple[int, ...]) -> tuple[int, ...]:
    """Pad a version core with trailing zeros to a fixed width.

    ``1.2`` and ``1.2.0`` are the same version; unpadded tuple
    comparison sorted the shorter spelling below the longer one.
    """
    return core + (0,) * max(0, 8 - len(core))


def _version_order_key(value: str) -> tuple:
    """Order canonical version names for the state monotonicity guard.

    The leading dotted-numeric core compares numerically.  Everything
    after the core is a suffix: a suffix carrying a prerelease marker
    (rc/beta/dev/…) sorts below the bare release with the same core,
    other suffix digits (build numbers, dates) break ties within the
    same prerelease class, decoration tokens (ABI spellings) contribute
    nothing, and the raw string is only the final tiebreak — with the
    shorter (canonical) spelling preferred over a decorated one.

    Audit M-3: when a vendor version has no leading dotted core at
    all (``build-1031-bundle-play``), fall back to the pre-W1
    semantics — every digit run in the string forms the core — instead
    of an empty core that sorted below every dotted version and kept
    the stale anchor forever.

    A7-02: recorded values may be code-qualified (``"88600 (8.8.6)"``);
    the order key is computed on the version NAME part, so a code-only
    hotfix does not outrank a newer name and the monotonicity guard
    still compares releases, not versionCodes.
    """
    from src.versioning import parse_candidate

    text = str(value).strip()
    parsed = parse_candidate(text)
    if parsed is not None:
        text = parsed.name
    core_match = re.match(r"[vV]?(\d+(?:\.\d+)*)", text)
    if core_match:
        core = tuple(int(part) for part in core_match.group(1).split("."))
        rest = text[core_match.end():]
    else:
        core = tuple(int(part) for part in re.findall(r"\d+", text))
        rest = ""
    is_prerelease, suffix_numbers = _suffix_analysis(rest)
    return (
        _pad_core(core),
        0 if is_prerelease else 1,
        suffix_numbers,
        -len(text),
        text,
    )


_VERSION_LIKE_RE = re.compile(r"^[vV]?\d+(\.\d+)*([-.].*)?$")


def _is_version_like(value: object) -> bool:
    """Whether a state value orders as a version (not a hash or word).

    Audit R7-B-07: the monotonic guard may only judge values that
    actually carry version order — dotted numeric tags (``2.6.3``,
    ``2026.12.09.1247``) or ``v``-prefixed ones.  Hashes and words
    (``main``, ``latest``, a 40-hex commit) have no order; comparing
    them by digit runs would be arbitrary, so they stay on the old
    unconditional-assignment path and are documented as such.
    """
    return isinstance(value, str) and bool(_VERSION_LIKE_RE.match(value.strip()))


def _describe_built_version(version: str, code: object) -> str:
    """Record a built APK as ``code (name)`` when its code is known.

    Audit R7-B-06 / A7-02: the recorded ``apk_<app>`` anchor is what
    check_apk_versions.py compares against, so it must carry the
    versionCode — otherwise a code-only hotfix re-release is
    invisible to update detection.  The manifest has carried
    version_code since W1-05; a missing or non-numeric code falls
    back to the bare canonical name.
    """
    from src.versioning import VersionCandidate, canonical_version

    name = canonical_version(version)
    code_text = str(code).strip() if code is not None else ""
    if not code_text.isdigit():
        return name
    try:
        return VersionCandidate(name=name, code=code_text).describe()
    except ValueError:
        return name


def _morphe_pair_would_rewind(
    state: dict, pair: tuple[str, str]
) -> bool:
    """Whether a proven Morphe pair would rewind the recorded anchor.

    The CLI/patch pair is proven — and consumed by the fallback —
    as one unit, so the guard judges the pair as a whole: if either
    element is version-like and older than the recorded value, the
    whole pair stays put (Audit R7-B-07).
    """
    for key, new in (("morphe_cli", pair[0]), ("morphe", pair[1])):
        old = state.get(key)
        if (
            old is not None
            and _is_version_like(old)
            and _is_version_like(new)
            and _monotonic_key(new) < _monotonic_key(str(old))
        ):
            return True
    return False


def withheld_pairs(
    root: Path = BUILD_RESULTS_DIR,
) -> set[tuple[str, str]]:
    """(app, source) pairs the VirusTotal gate withheld from the release.

    Build success alone must not advance a pair's recorded state
    (AO-X-02): a pair withheld by the gate never shipped, so marking
    its version as done would make the gap permanent — the next check
    would see the recorded version as current and never rebuild it.
    The gate records its decision in ``virustotal_exclusions.json``
    during create-release; the persist snapshot carries that file
    (repo root, the snapshot directory, or the build-results tree).
    """
    from scripts import virustotal_gate

    candidates = [
        Path("virustotal_exclusions.json"),
        Path("persist-inputs") / "virustotal_exclusions.json",
        root / "virustotal_exclusions.json",
    ]
    expected_tag = os.getenv("RELEASE_TAG", "").strip()
    for path in candidates:
        if not path.is_file():
            continue
        # Strict (RC-C V-A4 / RC-E E-VT-4): the first candidate that
        # exists is authoritative, and if it is corrupt or belongs to
        # another release that is an error — never a reason to fall
        # through to "no exclusions" and advance a withheld pair.
        items = virustotal_gate.load_exclusions(
            path, expected_tag=expected_tag, strict=True
        )
        return {
            (str(item.get("app_name") or ""), str(item.get("source") or ""))
            for item in items
            if item.get("app_name") and item.get("source")
        }
    # The gate always writes an exclusions file during create-release
    # and the snapshot step copies it; finding none anywhere means the
    # snapshot is incomplete.  Advancing state anyway would mark
    # withheld apps as shipped, so fail closed.
    raise virustotal_gate.ExclusionsError(
        "No virustotal_exclusions.json found in the persist snapshot "
        f"(looked in: {', '.join(str(path) for path in candidates)}). "
        "Refusing to advance state without the gate's decision."
    )


def successful_apk_versions(
    root: Path,
    successful_apps: set[str],
    failed_apps: set[str],
    withheld: set[tuple[str, str]] = frozenset(),
) -> dict[str, str]:
    """Resolve recorded APK versions from successful build input manifests.

    Builds run per (app, source), and each patch bundle declares its own
    compatible base versions, so two sources legitimately build the same
    app on different base versions (run 2026.12.08.1110: poweramp was
    built on build-1025 by hoomans and on build-1031 by mwbra130). The
    recorded ``apk_<app>`` value is the one check_apk_versions.py compares
    against the newest resolvable release, so divergent sources record
    the newest version any of them built. A single source that used two
    versions in one run is a genuine anomaly and keeps the previous
    record instead.
    """
    from src.versioning import VersionCandidate, canonical_version, parse_candidate

    versions_by_target: dict[tuple[str, str], set[str]] = {}
    if not root.is_dir():
        return {}
    for path in sorted(root.rglob("manifest.json")):
        try:
            manifest = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as error:
            print(f"::warning::Could not read APK input manifest {path}: {error}")
            continue
        if not isinstance(manifest, dict):
            print(f"::warning::Ignoring invalid APK input manifest {path}")
            continue
        app = str(manifest.get("app_name") or "")
        source = str(manifest.get("source") or "")
        version = str(manifest.get("version") or "").strip()
        if app not in successful_apps or app in failed_apps:
            continue
        if (app, source) in withheld:
            # Built but withheld by the VirusTotal gate or excluded
            # by the release gate: it did not ship, so its version
            # must not be recorded as done (PDCA P-02).
            print(
                f"Not advancing recorded APK version for {app} "
                f"({source}): withheld/excluded from the release."
            )
            continue
        if not version:
            print(f"::warning::APK input manifest has no version: {path}")
            continue
        # A7-02: record the code-qualified identity ("code (name)")
        # when the manifest carries the downloaded file's own
        # versionCode, so the next check_apk_versions run can detect a
        # versionName-preserving hotfix.  Without a code the bare name
        # is recorded exactly as before.
        version_code = str(manifest.get("version_code") or "").strip() or None
        versions_by_target.setdefault((app, source), set()).add(
            _describe_built_version(version, manifest.get("version_code"))
        )

    versions_by_app: dict[str, dict[str, str]] = {}
    conflicted_apps: set[str] = set()
    for (app, source), versions in versions_by_target.items():
        if len(versions) != 1:
            conflicted_apps.add(app)
            continue
        versions_by_app.setdefault(app, {})[source] = next(iter(versions))

    resolved: dict[str, str] = {}
    for app, by_source in versions_by_app.items():
        if app in conflicted_apps:
            continue
        distinct = set(by_source.values())
        if len(distinct) == 1:
            resolved[app] = next(iter(distinct))
        else:
            # PDCA P-33: name-only ordering made same-name/
            # different-code anchors compare equal, so max() over a
            # set was hash-seed dependent; include the code.
            newest = max(distinct, key=_monotonic_key)
            print(
                f"Successful builds for {app} used per-source APK versions "
                f"{by_source}; recording the newest built version {newest}."
            )
            resolved[app] = newest
    for app in sorted(conflicted_apps):
        print(
            f"::warning::A single source built {app} on conflicting APK "
            "versions in one run; keeping its previous recorded version."
        )
    return resolved


def _morphe_reports(root: Path = BUILD_RESULTS_DIR) -> list[dict]:
    reports: list[dict] = []
    if not root.is_dir():
        return reports
    for path in root.rglob("*.json"):
        try:
            report = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as error:
            # Never silent (RC-C V-A5): a dropped Morphe report can
            # only weaken the proven-tag evidence, and the reader
            # cannot tell it apart from a non-Morphe report.
            print(
                f"::warning::Skipping unreadable build report {path}: "
                f"{error}",
                flush=True,
            )
            continue
        if isinstance(report, dict) and report.get("source") == "morphe":
            reports.append(report)
    return reports


def _morphe_fallback_used(root: Path = BUILD_RESULTS_DIR) -> bool:
    """Return whether any Morphe matrix entry needed the safety fallback."""
    return any(
        report.get("toolchain_fallback_used") is True
        for report in _morphe_reports(root)
    )


def _morphe_proven_primary_tags(
    root: Path = BUILD_RESULTS_DIR,
) -> tuple[str, str] | None:
    """Return the exact fallback-free Morphe pair proven by this workflow run.

    Never infer a known-good tag from "latest" at persistence time: upstream can
    publish another release after the matrix build but before this job. Every
    Morphe report must instead agree on the exact CLI/patch asset versions that
    actually completed successfully in this run.
    """
    reports = _morphe_reports(root)
    if not reports or any(report.get("toolchain_fallback_used") is True for report in reports):
        return None

    cli_tags: set[str] = set()
    patch_tags: set[str] = set()
    for report in reports:
        if report.get("status") != "success":
            return None
        cli_tag = str(report.get("toolchain_primary_cli_tag") or "").strip()
        patch_tag = str(report.get("toolchain_primary_patch_tag") or "").strip()
        if not cli_tag or not patch_tag:
            return None
        cli_tags.add(cli_tag)
        patch_tags.add(patch_tag)

    if len(cli_tags) != 1 or len(patch_tags) != 1:
        return None
    return next(iter(cli_tags)), next(iter(patch_tags))


def _morphe_proven_primary_digests(
    root: Path = BUILD_RESULTS_DIR,
) -> tuple[str, str] | None:
    """Return the SHA-256 pair of the proven primary toolchain, if recorded.

    Mirrors :func:`_morphe_proven_primary_tags`: every Morphe report
    must be a fallback-free success and all reports must agree on one
    digest pair.  The digests let the toolchain fallback verify a
    re-downloaded known-good pair even after the tools-manifest pin
    has advanced past it (C5-10).  Reports from before digest
    recording existed yield None and the anchor advances without
    digests, exactly as before.
    """
    reports = _morphe_reports(root)
    if not reports or any(report.get("toolchain_fallback_used") is True for report in reports):
        return None

    cli_digests: set[str] = set()
    patch_digests: set[str] = set()
    for report in reports:
        if report.get("status") != "success":
            return None
        cli_digest = str(report.get("toolchain_primary_cli_sha256") or "").strip().lower()
        patch_digest = str(report.get("toolchain_primary_patch_sha256") or "").strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", cli_digest):
            return None
        if not re.fullmatch(r"[0-9a-f]{64}", patch_digest):
            return None
        cli_digests.add(cli_digest)
        patch_digests.add(patch_digest)

    if len(cli_digests) != 1 or len(patch_digests) != 1:
        return None
    return next(iter(cli_digests)), next(iter(patch_digests))


def _merge_concurrent_state(baseline: dict, desired: dict, fresh: dict) -> dict:
    """Apply only this run's state changes on top of the newest remote state.

    A documentation workflow or another writer can advance ``main`` while the
    build is running. Untouched keys keep the value from the newest remote file,
    while keys changed by this successful build remain authoritative.
    """
    merged = dict(fresh)
    all_keys = set(baseline) | set(desired)
    for key in all_keys:
        # One shared sentinel: a fresh object() per lookup made an
        # absent key compare unequal to itself, so every newly
        # recorded source looked like a concurrent remote change
        # (run 48704819352 warnings naming '<object object ...>').
        before = baseline.get(key, _MISSING)
        after = desired.get(key, _MISSING)
        if before == after:
            continue
        fresh_value = fresh.get(key, _MISSING)
        both_moved = fresh_value != before and fresh_value != after
        if both_moved:
            # Both sides moved the same key during this run.  This
            # run's successful build stays authoritative, but the
            # overwrite must not be silent (S-04): name the key and
            # both values so the discarded write is visible.
            shown_fresh = "<absent>" if fresh_value is _MISSING else repr(fresh_value)
            shown_after = "<absent>" if after is _MISSING else repr(after)
            print(
                f"::warning::State key {key!r} changed concurrently: "
                f"remote advanced it to {shown_fresh} while this run "
                f"recorded {shown_after}; keeping this run's value."
            )
        if key in desired:
            if (
                both_moved
                and isinstance(fresh_value, str)
                and isinstance(after, str)
                and (
                    key.startswith("apk_")
                    or (
                        _is_version_like(fresh_value)
                        and _is_version_like(after)
                    )
                )
            ):
                # Audit B-03 (C2-03), extended by R7-B-07: recorded
                # versions are monotonic anchors.  Blindly keeping
                # this run's value rewound the anchor when a
                # concurrent writer had already advanced it further;
                # keep the maximum by version order instead.  The
                # max-merge used to cover apk_* keys only; it now
                # covers every key whose two competing values both
                # order as versions (source tags, morphe/morphe_cli).
                # apk_* keeps its old behavior verbatim, including
                # for non-version-like values.
                # PDCA P-33: include versionCode so a same-name/
                # higher-code remote anchor is never rewound.
                winner = max((fresh_value, after), key=_monotonic_key)
                if winner != after:
                    print(
                        f"::warning::State key {key!r}: the remote "
                        f"value {fresh_value!r} is newer than this "
                        f"run's {after!r} by version order; keeping "
                        "the newer value."
                    )
                merged[key] = winner
            elif isinstance(desired.get(key), dict) and isinstance(fresh_value, dict):
                # HQ-M-19: merge dicts per-key so pair<->digest correspondence survives.
                dm = dict(fresh_value)
                for dk, dv in desired[key].items():
                    if dk in dm and isinstance(dm[dk], str) and isinstance(dv, str) and _is_version_like(dm[dk]) and _is_version_like(dv):
                        dm[dk] = max((dm[dk], dv), key=_monotonic_key)
                    else: dm[dk] = dv
                merged[key] = dm
            else:
                merged[key] = desired[key]
        else:
            merged.pop(key, None)
    return merged


def _advance_provider_health() -> bool:
    """Merge this run's provider outcomes into the health state (W2-01).

    Outcomes arrive via the persist snapshot
    (``persist-inputs/provider-outcomes``) or, for a local run, the
    workspace ``provider-outcomes`` directory — the first candidate
    that exists is authoritative.  Returns True when the committed
    health file changed.  A corrupt health file fails closed via
    ``provider_breaker.load_state``, like the state file above.
    """
    from src import provider_breaker

    records: list[dict] = []
    for directory in (
        Path("persist-inputs") / "provider-outcomes",
        Path("provider-outcomes"),
    ):
        if not directory.is_dir():
            continue
        for path in sorted(directory.glob("*.json")):
            try:
                loaded = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as error:
                print(f"::warning::Could not read provider outcomes {path}: {error}")
                continue
            if isinstance(loaded, list):
                records.extend(item for item in loaded if isinstance(item, dict))
        break
    if not records:
        return False
    before = (
        PROVIDER_HEALTH_FILE.read_text(encoding="utf-8")
        if PROVIDER_HEALTH_FILE.is_file()
        else ""
    )
    state = provider_breaker.load_state(PROVIDER_HEALTH_FILE)
    provider_breaker.apply_outcome_records(state, records)
    provider_breaker.save_state(state, PROVIDER_HEALTH_FILE)
    changed = before != PROVIDER_HEALTH_FILE.read_text(encoding="utf-8")
    if changed:
        print(
            "Advanced provider health state from "
            f"{len(records)} recorded outcome(s)."
        )
    return changed


def _git_command(args: tuple[str, ...]) -> list[str]:
    """Git argv, with one-shot credentials for network operations.

    The checkout runs with persist-credentials: false (AC-08), so a
    bare ``git push`` from this script has no credential and dies
    with "could not read Username" (run 48704819352: the publish
    loop retried that permanent auth failure 5 times, mislabelled
    as main advancing).  The helper reads the token from this
    process's environment at push time; the token itself never
    appears in argv or .git/config.
    """
    command = ["git"]
    if args and args[0] in ("fetch", "push"):
        for name in ("GITHUB_TOKEN", "GH_TOKEN"):
            if os.environ.get(name):
                helper = (
                    "!f() { test \"$1\" = get && "
                    "{ echo username=x-access-token; "
                    f"echo \"password=${name}\"; }}; }}; f"
                )
                command += ["-c", f"credential.helper={helper}"]
                break
    return [*command, *args]


def _is_git_auth_error(output: str) -> bool:
    # A bare HTTP 403 is NOT proof of a permanent credential failure:
    # run 51959119358 (2026-12-26) had fetch succeed and sibling jobs
    # push to main minutes before/after, yet this job's push got a
    # one-off 403 and the whole state advance (incl. panta v1.10.2)
    # was stranded because "403" aborted the retry loop.  Transient
    # 403s must go through the bounded retry loop; only markers that
    # prove the credential itself is missing/invalid abort at once.
    lowered = output.lower()
    return any(
        marker in lowered
        for marker in (
            "could not read username",
            "authentication failed",
            "invalid username or password",
            "permission to ",
        )
    )


def _git(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        _git_command(args),
        check=check,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )


def _read_json_object(path: Path) -> dict | None:
    if not path.is_file():
        return None
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise RuntimeError(
            f"committed-state handoff file {path} is unreadable: "
            f"{error}; refusing to drop it silently"
        ) from error
    if not isinstance(payload, dict):
        raise RuntimeError(
            f"committed-state handoff file {path} is not a JSON object"
        )
    return payload


def _head_json_object(path: Path, ref: str = "HEAD") -> dict:
    """The committed (``ref``) version of ``path``; {} when absent."""
    shown = _git("show", f"{ref}:{path}", check=False)
    if shown.returncode != 0:
        return {}
    try:
        payload = json.loads(shown.stdout or "{}")
    except ValueError:
        return {}
    return payload if isinstance(payload, dict) else {}


def _ledger_counts(payload: dict) -> dict[tuple[str, str], int]:
    counts: dict[tuple[str, str], int] = {}
    days = payload.get("days")
    if not isinstance(days, dict):
        return counts
    for day, entry in days.items():
        if not isinstance(entry, dict):
            continue
        by_source = entry.get("by_source")
        if not isinstance(by_source, dict):
            continue
        for source, count in by_source.items():
            if isinstance(count, int) and not isinstance(count, bool):
                counts[(str(day), str(source))] = count
    return counts


def _merge_history_chronological(
    fresh: dict, snapshot_history: set[str], cap: int
) -> list:
    """Append snapshot records after fresh history (time order).

    Sorted-string merge + cap drops records by count/hash order,
    not age, and can evict the current run's records.
    """
    existing = fresh.get("fold_history")
    merged: list = list(existing) if isinstance(existing, list) else []
    seen = {
        json.dumps(record, sort_keys=True)
        for record in merged
        if isinstance(record, (dict, str))
    }
    for record in sorted(snapshot_history):
        if record not in seen:
            merged.append(json.loads(record))
    return merged[-cap:]


def _history_keys(payload: dict) -> set[str]:
    history = payload.get("fold_history") if isinstance(payload, dict) else None
    if not isinstance(history, list):
        return set()
    return {
        json.dumps(record, sort_keys=True)
        for record in history
        if isinstance(record, (dict, str))
    }


def _capture_committed_state_handoff() -> dict:
    """Capture this run's ledger/signer delta before any reset.

    The persist job unpacks the create-release copies over the
    checkout, so the working tree holds base+delta while HEAD holds
    the base.  The delta (not the whole file) is what must survive
    the publish loop's reset to fresh origin/main, so a concurrent
    ledger/signer commit on main is merged, not overwritten.
    """
    handoff: dict = {
        "ledger_delta": {},
        "ledger_snapshot": {},
        "ledger_fold_tag": "",
        "ledger_history": set(),
        "signer": None,
        "signer_fold_tag": "",
        "signer_history": set(),
    }
    # The create-release ledger commit runs before persist: when
    # it succeeded, origin/main already carries base+delta and
    # re-applying the HEAD-based delta would double-count
    # (judicial reproduction 2027-01-01: 52 -> 98).  Fetch first
    # and treat origin/main as the landed truth per key: a key
    # origin already covers needs no delta; a key it does not
    # cover gets the full snapshot-minus-base delta (the commit
    # is atomic, so partial inclusion cannot happen).
    _git("fetch", "origin", "main", check=False)
    ledger = _read_json_object(VT_USAGE_LEDGER_FILE)
    if ledger is not None:
        base_payload = _head_json_object(VT_USAGE_LEDGER_FILE)
        base = _ledger_counts(base_payload)
        origin_payload = _head_json_object(
            VT_USAGE_LEDGER_FILE, "origin/main"
        )
        snapshot_counts = _ledger_counts(ledger)
        handoff["ledger_snapshot"] = snapshot_counts
        # Only this run's fold records: subset判定 against the
        # whole history breaks once the cap drops old records.
        handoff["ledger_history"] = (
            _history_keys(ledger) - _history_keys(base_payload)
        )
        if isinstance(ledger.get("last_fold_tag"), str):
            handoff["ledger_fold_tag"] = ledger["last_fold_tag"]
        # Landed判定 is fold history, never counts: a concurrent
        # run can push origin's count past our snapshot without
        # our delta in it (judicial reproduction: snapshot 52,
        # origin 56 from another run, true total 102).
        landed = bool(handoff["ledger_history"]) and (
            handoff["ledger_history"] <= _history_keys(origin_payload)
        )
        if not landed:
            for key, count in snapshot_counts.items():
                delta = count - base.get(key, 0)
                if delta > 0:
                    handoff["ledger_delta"][key] = delta
    signer = _read_json_object(SIGNER_REGISTRY_FILE)
    if signer is not None:
        handoff["signer"] = (
            _head_json_object(SIGNER_REGISTRY_FILE),
            signer,
        )
        if isinstance(signer.get("last_fold_tag"), str):
            handoff["signer_fold_tag"] = signer["last_fold_tag"]
        handoff["signer_history"] = _history_keys(signer) - _history_keys(
            handoff["signer"][0]
        )
    return handoff


def _apply_committed_state_handoff(handoff: dict) -> bool:
    """Merge the captured delta into the post-reset files.

    Returns True when a file changed.  Raises when a positive
    ledger delta does not land -- delta present, ledger unchanged
    must fail loudly, never publish green with accounting lost.
    """
    # Backstop for the recovered-tag guard: new fold-history
    # records under a resume-forbidden tag mean a fold happened
    # under that tag in this run (the aggregate steps refuse
    # it); applying the delta would double-count the recovered
    # synthetic fold.  Normal runs only carry their own new
    # tag here, so this never fires for them.
    for history_key in ("ledger_history", "signer_history"):
        for record_key in handoff.get(history_key) or set():
            try:
                record = json.loads(record_key)
            except (TypeError, ValueError):
                continue
            if isinstance(record, dict):
                assert_tag_may_fold(
                    str(record.get("tag") or ""),
                    "persist committed-state handoff",
                )
    # Same backstop for a delta whose fold left no history
    # record: only when a delta / signer difference is actually
    # being applied, so a residual last_fold_tag from an older
    # fold never false-positives a no-op handoff.
    if handoff.get("ledger_delta"):
        assert_tag_may_fold(
            str(handoff.get("ledger_fold_tag") or ""),
            "persist committed-state handoff",
        )
    signer_pair = handoff.get("signer")
    if signer_pair and (
        handoff.get("signer_history")
        or signer_pair[0] != signer_pair[1]
    ):
        assert_tag_may_fold(
            str(handoff.get("signer_fold_tag") or ""),
            "persist committed-state handoff",
        )
    changed = False
    delta: dict[tuple[str, str], int] = handoff.get("ledger_delta") or {}
    snapshot_counts: dict[tuple[str, str], int] = (
        handoff.get("ledger_snapshot") or {}
    )
    if delta:
        fresh = _read_json_object(VT_USAGE_LEDGER_FILE) or {
            "version": 1,
            "days": {},
        }
        days = fresh.get("days")
        if not isinstance(days, dict):
            raise RuntimeError(
                f"{VT_USAGE_LEDGER_FILE} on main has an unknown shape; "
                "refusing to drop the VT usage delta silently"
            )
        before = _ledger_counts(fresh)
        # Idempotence by fold history, never counts: fresh
        # already carrying the snapshot's fold records means our
        # commit landed; a concurrent run's larger count without
        # our records must still receive the delta.
        snapshot_history = handoff.get("ledger_history") or set()
        if snapshot_history and snapshot_history <= _history_keys(fresh):
            delta = {}
        for (day, source), count in sorted(delta.items()):
            entry = days.setdefault(day, {"by_source": {}, "total": 0})
            if not isinstance(entry, dict) or not isinstance(
                entry.get("by_source"), dict
            ):
                raise RuntimeError(
                    f"{VT_USAGE_LEDGER_FILE} day {day} has an unknown "
                    "shape; refusing to drop the VT usage delta"
                )
            entry["by_source"][source] = (
                int(entry["by_source"].get(source) or 0) + count
            )
            entry["total"] = sum(
                value
                for value in entry["by_source"].values()
                if isinstance(value, int)
            )
        # Retention parity with record_vt_api_usage (31 days):
        # never resurrect a pruned day via an old delta.
        if days:
            import datetime

            newest = max(
                datetime.date.fromisoformat(day) for day in days
            )
            cutoff = newest - datetime.timedelta(days=30)
            for day in list(days):
                if datetime.date.fromisoformat(day) < cutoff:
                    del days[day]
        fold_tag = handoff.get("ledger_fold_tag") or ""
        if fold_tag:
            fresh["last_fold_tag"] = fold_tag
        snapshot_history = handoff.get("ledger_history") or set()
        if snapshot_history:
            fresh["fold_history"] = _merge_history_chronological(
                fresh, set(snapshot_history), 500
            )
        VT_USAGE_LEDGER_FILE.write_text(
            json.dumps(fresh, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        after = _ledger_counts(
            _read_json_object(VT_USAGE_LEDGER_FILE) or {}
        )
        # Retention-pruned days legitimately do not land.
        import datetime as _datetime

        newest_day = max(
            (day for day, _ in list(delta) + list(after)),
            default=None,
        )
        cutoff_day = None
        if newest_day is not None:
            cutoff_day = (
                _datetime.date.fromisoformat(newest_day)
                - _datetime.timedelta(days=30)
            ).isoformat()
        for key, count in delta.items():
            if cutoff_day is not None and key[0] < cutoff_day:
                continue
            if after.get(key, 0) - before.get(key, 0) < count:
                raise RuntimeError(
                    f"VT usage delta {key} +{count} did not land in "
                    f"{VT_USAGE_LEDGER_FILE}"
                )
        if delta:
            changed = True
    signer_pair = handoff.get("signer")
    if signer_pair:
        base, snapshot = signer_pair
        fresh = _read_json_object(SIGNER_REGISTRY_FILE) or {"apps": {}}
        signer_history = handoff.get("signer_history") or set()
        if signer_history and signer_history <= _history_keys(fresh):
            return changed  # already landed; never double-count
        merged = _merge_signer_registry(base, snapshot, fresh)
        if signer_history:
            fresh["fold_history"] = _merge_history_chronological(
                fresh, set(signer_history), 2000
            )
            merged = True
        fold_tag = handoff.get("signer_fold_tag") or ""
        if (
            fold_tag
            and fresh.get("last_fold_tag") != fold_tag
            and (
                signer_history
                or signer_pair[0] != signer_pair[1]
            )
        ):
            # Only stamp when this run's fold is represented
            # (new history or an actual registry difference).
            # Stamping a residual last_fold_tag on a no-op
            # handoff would regress fresh's newer tag and force
            # a pointless persist commit (judicial 2027-01-02).
            fresh["last_fold_tag"] = fold_tag
            merged = True
        if merged:
            SIGNER_REGISTRY_FILE.write_text(
                json.dumps(fresh, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
            changed = True
    return changed


def _signer_list(record: dict) -> list[str]:
    signers = record.get("signer_sha256")
    if isinstance(signers, str):
        signers = [signers]
    if not isinstance(signers, list):
        return []
    return sorted(
        {str(value) for value in signers if isinstance(value, str)}
    )


def _obs_count(record: dict) -> int | None:
    value = record.get("observations")
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value


def _merge_signer_registry(base: dict, snapshot: dict, fresh: dict) -> bool:
    """Fold snapshot-minus-base signer observations into ``fresh``.

    Only providers the snapshot actually changed against ``base``
    are merged, so a provider deleted on main is not resurrected
    by an unchanged snapshot copy.  A provider whose signer set
    the snapshot replaced (record_signer_observation resets the
    entry) wins wholesale when fresh still holds the base record;
    when fresh already covers the snapshot (create-release commit
    landed, persist re-run) the merge is a no-op instead of
    double-counting observations.  The ``changes`` SIGNER_CHANGE
    records merge by deduplicated union.
    """
    changed = False
    fresh_apps = fresh.setdefault("apps", {})
    if not isinstance(fresh_apps, dict):
        raise RuntimeError(
            f"{SIGNER_REGISTRY_FILE} on main has an unknown shape; "
            "refusing to drop signer observations silently"
        )
    # changes: union of snapshot records not already in fresh.
    snap_changes = snapshot.get("changes") if isinstance(snapshot, dict) else None
    if isinstance(snap_changes, list) and snap_changes:
        fresh_changes = fresh.setdefault("changes", [])
        if not isinstance(fresh_changes, list):
            raise RuntimeError(
                f"{SIGNER_REGISTRY_FILE} changes is not a list; "
                "refusing to drop SIGNER_CHANGE records silently"
            )
        for record in snap_changes:
            if record not in fresh_changes:
                fresh_changes.append(record)
                changed = True
    base_apps = base.get("apps") if isinstance(base, dict) else {}
    snap_apps = snapshot.get("apps") if isinstance(snapshot, dict) else {}
    if not isinstance(snap_apps, dict):
        return changed
    if not isinstance(base_apps, dict):
        base_apps = {}
    for app, snap_entry in snap_apps.items():
        if not isinstance(snap_entry, dict):
            continue
        snap_providers = snap_entry.get("providers")
        if not isinstance(snap_providers, dict):
            continue
        base_entry = base_apps.get(app)
        base_providers = (
            base_entry.get("providers")
            if isinstance(base_entry, dict)
            else {}
        )
        if not isinstance(base_providers, dict):
            base_providers = {}
        for provider, snap_record in snap_providers.items():
            if not isinstance(snap_record, dict):
                continue
            base_record = base_providers.get(provider)
            if not isinstance(base_record, dict):
                base_record = {}
            if snap_record == base_record:
                continue  # unchanged: never resurrect deletions
            fresh_entry = fresh_apps.setdefault(app, {"providers": {}})
            if not isinstance(fresh_entry, dict):
                continue
            fresh_providers = fresh_entry.setdefault("providers", {})
            if not isinstance(fresh_providers, dict):
                continue
            fresh_record = fresh_providers.get(provider)
            if not isinstance(fresh_record, dict):
                fresh_record = {}
            snap_signers = _signer_list(snap_record)
            base_signers = _signer_list(base_record)
            fresh_signers = _signer_list(fresh_record)
            snap_obs = _obs_count(snap_record)
            base_obs = _obs_count(base_record)
            fresh_obs = _obs_count(fresh_record)
            # Already landed (create-release commit / re-run):
            # fresh covers the snapshot, adding delta would
            # double-count.
            if fresh_record == snap_record:
                continue  # identical record already on main
            replaced = bool(base_record) and snap_signers != base_signers
            if replaced and fresh_signers == base_signers:
                # Snapshot replaced the recorded signer and fresh
                # still holds the base: snapshot record wins
                # wholesale (old signer must not be unioned back).
                if fresh_providers.get(provider) != snap_record:
                    fresh_providers[provider] = dict(snap_record)
                    changed = True
                continue
            if not fresh_record:
                fresh_providers[provider] = dict(snap_record)
                changed = True
                continue
            delta_obs = (
                snap_obs - base_obs
                if snap_obs is not None and base_obs is not None
                else snap_obs
                if snap_obs is not None and not base_record
                else 0
            )
            if delta_obs and delta_obs > 0:
                merged_obs = (fresh_obs or 0) + delta_obs
                if fresh_record.get("observations") != merged_obs:
                    fresh_record["observations"] = merged_obs
                    changed = True
            merged_signers = sorted(set(fresh_signers) | set(snap_signers))
            if fresh_record.get("signer_sha256") != merged_signers:
                fresh_record["signer_sha256"] = merged_signers
                changed = True
            for field, pick in (("first_seen", min), ("last_seen", max)):
                values = [
                    str(value)
                    for value in (
                        fresh_record.get(field),
                        snap_record.get(field),
                    )
                    if isinstance(value, str) and value
                ]
                if values and fresh_record.get(field) != pick(values):
                    fresh_record[field] = pick(values)
                    changed = True
            if "seeded_from" not in fresh_record and (
                "seeded_from" in snap_record
            ):
                fresh_record["seeded_from"] = snap_record["seeded_from"]
                changed = True
    return changed


def _publish_success_outputs_to_main(
    baseline: dict,
    desired: dict,
    *,
    attempts: int = 5,
) -> None:
    """Publish successful state and the current download catalog atomically.

    Each retry resets to the newest origin/main, reapplies only this run's state
    delta, and regenerates the catalog from the GitHub Releases API. Therefore
    a concurrent documentation commit cannot make the catalog stale again.
    """
    _git("config", "user.name", "github-actions[bot]")
    _git("config", "user.email", "github-actions[bot]@users.noreply.github.com")
    # Capture the create-release ledger/signer delta BEFORE the
    # first reset wipes the unpacked copies (2027-01-01 loss).
    handoff = _capture_committed_state_handoff()

    last_error = ""
    for attempt in range(1, attempts + 1):
        _git("fetch", "origin", "main")
        _git("reset", "--hard", "origin/main")

        fresh = _read_state()
        merged = _merge_concurrent_state(baseline, desired, fresh)
        _write_state(merged)
        # The reset above reverted the health file to main's
        # version; re-apply this run's outcomes (the outcomes
        # directory is untracked and survives the reset).
        _advance_provider_health()
        _advance_version_code_floors()
        _apply_committed_state_handoff(handoff)
        releases = _refresh_direct_download_catalog()
        _refresh_obtainium_catalog(releases=releases)
        _refresh_app_status_catalog()
        _git(
            "add",
            "--",
            str(STATE_FILE),
            str(PROVIDER_HEALTH_FILE),
            str(DIRECT_DOWNLOAD_FILE),
            str(DIRECT_DOWNLOAD_JA_FILE),
            str(OBTAINIUM_FILE),
            str(OBTAINIUM_IMPORT_FILE),
            str(OBTAINIUM_IMPORT_DIR),
            str(OBTAINIUM_MIGRATIONS_FILE),
            str(APP_STATUS_FILE),
            str(APP_STATUS_JA_FILE),
            str(VERSION_CODE_FLOORS_FILE),
            *(str(path) for path in COMMITTED_STATE_HANDOFF_FILES if path.exists()),
        )

        staged = _git(
            "diff",
            "--cached",
            "--quiet",
            "--",
            str(STATE_FILE),
            str(PROVIDER_HEALTH_FILE),
            str(DIRECT_DOWNLOAD_FILE),
            str(DIRECT_DOWNLOAD_JA_FILE),
            str(OBTAINIUM_FILE),
            str(OBTAINIUM_IMPORT_FILE),
            str(OBTAINIUM_IMPORT_DIR),
            str(OBTAINIUM_MIGRATIONS_FILE),
            str(APP_STATUS_FILE),
            str(APP_STATUS_JA_FILE),
            str(VERSION_CODE_FLOORS_FILE),
            *(str(path) for path in COMMITTED_STATE_HANDOFF_FILES if path.exists()),
            check=False,
        )
        if staged.returncode == 0:
            print("Successful state and direct-download catalog are already current on main.")
            return

        _git(
            "commit",
            "-m",
            "chore: record successful state and refresh direct downloads [skip ci]",
        )
        pushed = _git("push", "origin", "HEAD:main", check=False)
        if pushed.returncode == 0:
            print(f"Published successful state and direct downloads on attempt {attempt}.")
            return

        last_error = (pushed.stdout or "git push failed").strip()
        if _is_git_auth_error(last_error):
            # Permanent: retrying cannot mint a credential, and
            # labelling it "main advanced" hid the real cause for
            # a whole run (48704819352).
            raise RuntimeError(
                "could not publish successful outputs: git push "
                f"authentication failed: {last_error}"
            )
        if attempt < attempts:
            # Backoff also covers transient push 403s (run
            # 51959119358); a non-fast-forward loser recovers on the
            # first retry from fresh origin/main either way.
            delay = min(30, 2 ** attempt)
            print(
                "successful-state publication did not land; retrying from "
                f"fresh origin/main in {delay}s (attempt {attempt}/{attempts})."
            )
            time.sleep(delay)

    raise RuntimeError(
        f"could not publish successful outputs after {attempts} attempts: {last_error}"
    )


# These helpers must stay ABOVE the __main__ guard at the end of
# this file: when run as a script, main() executes at the guard,
# so any def below it does not exist yet (2026-12-11 targeted run
# 48699819142: NameError: _monotonic_key in Persist Successful
# Upstream State; importing the module hid it from tests).
def _monotonic_key(value) -> tuple:
    """HQ-M-16: monotonic guard key including versionCode.

    ``_version_order_key`` deliberately orders by name only (R7-A);
    the guard must ALSO see the code, so a same-name/lower-code build
    cannot overwrite the anchor. Code is the final numeric element.
    """
    from src.versioning import parse_candidate
    parsed = parse_candidate(str(value).strip())
    code = 0
    if parsed is not None:
        try: code = int(parsed.code)
        except (TypeError, ValueError): code = 0
    return (_version_order_key(value), code)


def prefer_complete_entry(entries: list[dict]) -> dict | None:
    """HQ-M-17: a partial resume snapshot must not shadow a complete prior entry.

    Completeness = number of populated values; the most complete entry
    wins, ties keep the later (current-attempt) entry.
    """
    best = None; best_score = -1
    for e in entries:
        if not isinstance(e, dict): continue
        score = sum(1 for v in e.values() if v not in (None, "", [], {}))
        if score >= best_score: best, best_score = e, score
    return best


def main(argv: list[str] | None = None) -> None:
    global _RECORDED_WITHHELD, _RECORDED_EXCLUDED
    args = list(argv or [])  # __main__ passes sys.argv[1:]
    if args:
        if args == ["--repair-floors-from-release-details"]:
            # Recovery for a published release whose persist job
            # failed before advancing the floors (PDCA P-01/E-M7).
            repair_floors_from_release_details()
            return
        raise SystemExit(
            "usage: save_successful_state.py "
            "[--repair-floors-from-release-details]"
        )
    baseline = _read_state()
    state = dict(baseline)
    failed_sources, failed_apps = build_outcomes()
    successful_sources, successful_apps = successful_builds()
    if failed_sources or failed_apps:
        print(
            "Partial persistence: keeping pending state for failed sources "
            f"{sorted(failed_sources)} and apps {sorted(failed_apps)}."
        )
    withheld_early = withheld_pairs()  # HQ-L-17: withheld check BEFORE Morphe pair advance
    # PDCA P-02: legs the release gate excluded did not ship; like
    # VirusTotal-withheld legs, their state must not advance.
    excluded = excluded_pairs()
    _RECORDED_EXCLUDED = excluded
    if excluded:
        print(
            "Release gate excluded these pairs from the release; "
            "their recorded state will not advance: "
            + ", ".join(f"{app} ({source})" for app, source in sorted(excluded))
        )
    morphe_fallback_used = _morphe_fallback_used() or "morphe" in failed_sources or any(s == "morphe" for _a, s in withheld_early | excluded)
    morphe_proven_tags = (
        None if morphe_fallback_used else _morphe_proven_primary_tags()
    )
    if morphe_fallback_used:
        print(
            "Morphe last-known-good toolchain remains unchanged because at least "
            "one matrix build required fallback in this run."
        )
    elif morphe_proven_tags:
        if _morphe_pair_would_rewind(state, morphe_proven_tags):
            # Audit R7-B-07: the pair is the fallback's anchor; a
            # proven-but-older pair (stale reports, pinned manual
            # run) must not rewind it — and the digests bound to the
            # recorded pair stay untouched with it.
            print(
                "::warning::Proven Morphe toolchain pair "
                f"CLI={morphe_proven_tags[0]} patches={morphe_proven_tags[1]} "
                "is older than the recorded pair; keeping the recorded "
                "pair so the fallback anchor never rewinds."
            )
        else:
            state["morphe_cli"], state["morphe"] = morphe_proven_tags
            print(
                "Advanced Morphe last-known-good toolchain to the exact pair proven "
                f"by this run: CLI={morphe_proven_tags[0]} patches={morphe_proven_tags[1]}."
            )
            # Keep the anchor's digests bound to the pair they belong to:
            # replace the recorded pair wholesale, or drop it when this
            # run recorded no digests, so stale digests can never be
            # mistaken for the new pair's (C5-10).
            proven_digests = _morphe_proven_primary_digests()
            if proven_digests:
                state["morphe_toolchain_digests"] = {
                    "cli_tag": morphe_proven_tags[0],
                    "patch_tag": morphe_proven_tags[1],
                    "cli_sha256": proven_digests[0],
                    "patch_sha256": proven_digests[1],
                }
            else:
                # Audit m-6: only drop the recorded digests when the pair
                # actually changed.  Re-proving the SAME pair with
                # digest-less reports (mixed tooling during a rollout)
                # must not silently disarm the fallback's verification
                # anchor.
                existing_digests = state.get("morphe_toolchain_digests")
                if not (
                    isinstance(existing_digests, dict)
                    and existing_digests.get("cli_tag") == morphe_proven_tags[0]
                    and existing_digests.get("patch_tag") == morphe_proven_tags[1]
                ):
                    state.pop("morphe_toolchain_digests", None)
    else:
        print(
            "Morphe build reports did not contain one consistent proven primary "
            "toolchain pair; retaining the existing safety anchor."
        )

    try:
        resolved_source_tags = json.loads(os.getenv("SOURCE_TAGS_JSON", "{}"))
    except json.JSONDecodeError as error:
        raise RuntimeError("SOURCE_TAGS_JSON must be valid JSON") from error
    if not isinstance(resolved_source_tags, dict):
        raise RuntimeError("SOURCE_TAGS_JSON must be a JSON object")
    # A source with any withheld/excluded leg stays pending even
    # when another leg of the same source shipped: advancing the
    # tag would hide the unshipped leg from the next detection.
    blocked_sources = {source for _app, source in withheld_early | excluded}
    advance_successful_source_tags(
        state,
        resolved_source_tags,
        successful_sources,
        failed_sources | blocked_sources,
        recorded_withdrawn=_recorded_source_release_withdrawn,
    )

    withheld = withheld_pairs()
    _RECORDED_WITHHELD = withheld
    if withheld:
        print(
            "VirusTotal gate withheld these pairs from the release; "
            "their recorded state will not advance: "
            + ", ".join(f"{app} ({source})" for app, source in sorted(withheld))
        )
    apk_versions = successful_apk_versions(
        Path("base-apk-inputs"),
        successful_apps,
        failed_apps,
        withheld | excluded,
    )
    for app, version in apk_versions.items():
        key = f"apk_{app}"
        recorded = str(state.get(key) or "")
        if recorded and _monotonic_key(version) < _monotonic_key(
            recorded
        ):
            # Monotonicity guard: the recorded version is the anchor
            # check_apk_versions.py compares new releases against.  A
            # run that happened to build an older base (e.g. an
            # upstream listing hiccup) must not regress it.
            print(
                f"::warning::Built APK version {version} for {app} is "
                f"older than the recorded {recorded}; keeping the "
                "recorded version."
            )
            continue
        state[key] = version
    _write_state(state)
    desired = _read_state()
    _advance_provider_health()

    # This job runs only after create-release succeeds. Publishing the direct
    # catalog here guarantees that a successful Release and its links advance
    # together instead of depending on a second workflow_run trigger.
    if os.getenv("GITHUB_ACTIONS", "").lower() == "true":
        _publish_success_outputs_to_main(baseline, desired)


if __name__ == "__main__":
    main(sys.argv[1:])
