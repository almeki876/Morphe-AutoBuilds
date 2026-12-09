"""Transfer build outputs through a per-run DRAFT release instead of artifacts.

GitHub Actions artifact storage has a hard quota, and large APK artifacts
across many runs filled it: probe run 48194937058 failed at
"Upload Download Result" with "Artifact storage quota has been hit" even
though the payload was a tiny text file.  Release assets do NOT count
toward the artifact storage quota, so each full-mode run now creates one
draft release for its (minute-granular, timestamped) tag and uses it as
the transfer hub:

- an early ``ensure-draft`` job creates the draft (idempotent, race safe);
- build jobs upload finished APKs plus small per-job payloads (build /
  download status, VirusTotal chunks, shared base-APK inputs) as assets;
- downstream jobs collect the assets back into the exact directory layout
  the old artifact downloads produced;
- the finalization step deletes the transfer-only assets and publishes
  the draft;
- a failed or cancelled run leaves its draft behind, so every full run
  sweeps other runs' leftover timestamp-tagged drafts early
  (``cleanup-stale``); published releases and the cache drafts are
  never touched, and a cleanup failure never fails the build.

Transfer asset names use ``ci-transfer-<kind>--<app>--<source>--<file>``.
App/source slugs and payload file names never contain a double hyphen
(verified against my-patch-config.json), so the name parses unambiguously.
Final APK assets keep their plain file names: they are the assets the
published release is supposed to carry.

Uploads stage a copy under the exact transfer name: `gh release upload
<tag> <file>#<name>` does NOT rename the asset (the `#...` part becomes
the asset's LABEL; the NAME stays the local file's basename).  Run #9
uploaded every transfer asset under its plain basename that way, so
collect silently skipped them all and the release failed at the
VirusTotal cache export.  Never reintroduce the `#` form here.

A published release is never touched: if a release with the tag already
exists and is not a draft, every operation here fails loudly instead of
overwriting it (the tag-collision lesson from create_release.py).
"""

from __future__ import annotations

import argparse
import json
import os
import random
import re
import shutil
import subprocess
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

TRANSFER_PREFIX = "ci-transfer-"
SEPARATOR = "--"
UPLOAD_ATTEMPTS = 5

# Cross-check policy for list_asset_names (AO2-X-06): how many times
# the paginated endpoint is retried, and the size at which the
# single-fetch `gh release view` listing may be truncated (GraphQL
# first:100) so a failed cross-check must fail closed.
ASSET_LIST_ATTEMPTS = 3
VIEW_ASSET_LIMIT = 100

# Payload kinds carried as transfer assets.
KIND_BUILD_STATUS = "build-status"
KIND_DOWNLOAD_STATUS = "download-status"
KIND_VT_REPORT = "vt-report"
KIND_BASE_INPUT = "base-input"
KIND_APK_SOURCES = "apk-sources"


def run(command: list[str], *, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(command, check=check, text=True, capture_output=True)


def github_asset_name(name: str) -> str:
    """The name GitHub stores for an uploaded asset with this file name.

    This is the SINGLE canonical stored-name rule (AO2-X-03); the
    copies that used to live in prepare_release_assets.py and
    check_release_assets.py were deleted and both import this one.
    Three name spaces, never conflated:

    1. Local filename (creation, src side): ``+`` -> ``-``.
    2. GitHub stored name (comparison, this function): ``+`` is
       PRESERVED — ``re.sub(r"[^A-Za-z0-9._+-]", ".", name)``.  The
       repo's own published catalog proves it: the stored name keeps
       ``+`` and only its URL form shows ``%2B``.
    3. URL form (download links only): percent-encode with
       ``urllib.parse.quote(name, safe="")`` (``+`` -> ``%2B``), never
       stored back into the comparison form.

    Characters outside ``[A-Za-z0-9._+-]`` become dots: a locally
    produced ``...-v351.11 - Stable.apk`` is stored — and listed, and
    downloaded — as ``...-v351.11.-.Stable.apk``.  Any comparison
    between a recorded local output name and an asset name from the
    release must go through this form: run #12's Discord APK was
    restored as "unattributed" and then dropped from the release
    because the recorded name still had its spaces.  ``"a b.apk"``
    and ``"a+b.apk"`` are DISTINCT stored names (``"a.b.apk"`` vs
    ``"a+b.apk"``) — they do not collide.
    """
    return re.sub(r"[^A-Za-z0-9._+-]", ".", name)


def transfer_asset_name(kind: str, app: str, source: str, filename: str) -> str:
    return f"{TRANSFER_PREFIX}{kind}{SEPARATOR}{app}{SEPARATOR}{source}{SEPARATOR}{filename}"


def parse_transfer_asset_name(name: str) -> tuple[str, str, str, str] | None:
    """Return (kind, app, source, filename) for a transfer asset name."""
    if not name.startswith(TRANSFER_PREFIX):
        return None
    parts = name[len(TRANSFER_PREFIX):].split(SEPARATOR)
    if len(parts) != 4:
        return None
    kind, app, source, filename = parts
    if not kind or not app or not source or not filename:
        return None
    return kind, app, source, filename


def is_transfer_asset(name: str) -> bool:
    return parse_transfer_asset_name(name) is not None


class ReleaseInfoError(RuntimeError):
    """A release lookup failed for a reason other than "not found"."""


def release_info(tag: str, repository: str) -> dict | None:
    """Return the gh JSON view of a release, or None when it does not exist.

    Only a genuine "release not found" maps to None.  Any other gh
    failure (auth, rate limit, network) raises ReleaseInfoError
    (RC-A A1-F02): converting those to None made callers act on the
    false premise "the release does not exist" — collect restored
    nothing and exited 0, and failure reporting silently processed
    zero apps while the step stayed green.
    """
    result = run(
        [
            "gh", "release", "view", tag,
            "--repo", repository,
            "--json", "isDraft,tagName,assets",
        ],
        check=False,
    )
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip()
        if "not found" in detail.lower():
            return None
        raise ReleaseInfoError(
            f"Could not read release {tag} in {repository}: {detail}"
        )
    return json.loads(result.stdout)


def _paginated_asset_names(tag: str, repository: str) -> list[str]:
    """Every asset name on the release, via the paginated REST endpoint.

    ``gh release view`` fetches the release in a single REST call and
    never paginates the embedded assets array, so its listing is an
    unverified completeness premise for drafts holding several
    hundred assets (RC-A A1-F01).  The dedicated assets endpoint is
    paginated; walking it is the cross-check.
    """
    id_result = run(
        [
            "gh", "api", f"repos/{repository}/releases/tags/{tag}",
            "--jq", ".id",
        ],
        check=False,
    )
    release_id = (id_result.stdout or "").strip()
    if id_result.returncode != 0 or not release_id.isdigit():
        raise ReleaseInfoError(
            f"Could not resolve the numeric id of release {tag} in "
            f"{repository}: {(id_result.stderr or '').strip()}"
        )
    result = run(
        [
            "gh", "api", "--paginate",
            f"repos/{repository}/releases/{release_id}/assets?per_page=100",
            "--jq", ".[].name",
        ],
        check=False,
    )
    if result.returncode != 0:
        raise ReleaseInfoError(
            f"Could not list assets of release {tag} in {repository}: "
            f"{(result.stderr or '').strip()}"
        )
    return [
        line.strip() for line in result.stdout.splitlines() if line.strip()
    ]


def ensure_draft(tag: str, repository: str, *, title: str) -> dict:
    """Create the per-run draft release, reusing an existing draft.

    Race safe: parallel callers may both observe "no release" and both try
    to create; the loser re-reads and reuses the winner's draft.  A
    published release with this tag is a hard error, never overwritten.
    """
    for _ in range(3):
        info = release_info(tag, repository)
        if info is not None:
            if not info.get("isDraft"):
                raise RuntimeError(
                    f"Release {tag} already exists and is published; "
                    "refusing to reuse or overwrite it. Re-run the workflow "
                    "so a fresh tag is generated."
                )
            return info
        created = run(
            [
                "gh", "release", "create", tag,
                "--repo", repository,
                "--draft",
                "--title", title,
                "--notes",
                "Build in progress. Assets are uploaded here during the "
                "run; transfer-only assets are removed before publishing.",
            ],
            check=False,
        )
        if created.returncode == 0:
            info = release_info(tag, repository)
            if info is not None:
                return info
        # Lost a creation race (or a transient error): loop and re-read.
        time.sleep(2)
    raise RuntimeError(f"Could not create or reuse draft release {tag}")


def _upload_file(tag: str, repository: str, path: Path) -> None:
    """Run one `gh release upload`, retrying transient failures."""
    last_error: subprocess.CompletedProcess[str] | None = None
    for attempt in range(1, UPLOAD_ATTEMPTS + 1):
        result = run(
            [
                "gh", "release", "upload", tag, str(path),
                "--repo", repository,
                "--clobber",
            ],
            check=False,
        )
        if result.returncode == 0:
            return
        last_error = result
        if attempt < UPLOAD_ATTEMPTS:
            # Exponential backoff with jitter: with ~94 matrix jobs
            # uploading transfer assets to one draft release, transient
            # (secondary) rate limits clear in tens of seconds, so the
            # old ~15 s linear window was the weakest link (HQ-2).
            time.sleep(min(60, 5 * 2 ** attempt) + random.uniform(0, 5))
    detail = (last_error.stderr or last_error.stdout or "").strip() if last_error else ""
    raise RuntimeError(f"Failed to upload release asset {path.name} to {tag}: {detail}")


def upload_asset(tag: str, repository: str, path: Path, *, asset_name: str | None = None) -> None:
    """Upload one file as a release asset, retrying transient failures.

    ``--clobber`` makes job retries idempotent: re-uploading the same
    asset name replaces the previous copy instead of failing.

    NOTE: `gh release upload <tag> <file>#<name>` does NOT rename the
    asset.  The `#...` part becomes the asset's LABEL; the asset's NAME
    stays the local file's basename (cli/cli
    pkg/cmd/release/shared/upload.go: AssetsFromArgs sets Name to the
    file's basename and Label to the `#` part, and uploadAsset sends
    `?name=<basename>&label=<label>`).  Run #9 proved it: every
    ci-transfer-* upload landed under its plain basename, so collect
    (which matches on names) silently skipped them all and the release
    failed at the VirusTotal cache export.  When a different asset name
    is wanted, stage a copy under exactly that name and upload the copy.
    """
    name = asset_name or path.name
    if name == path.name:
        _upload_file(tag, repository, path)
        return
    with tempfile.TemporaryDirectory(prefix="morphe-upload-") as tmp:
        staged = Path(tmp) / name
        shutil.copyfile(path, staged)
        _upload_file(tag, repository, staged)


def delete_asset(tag: str, repository: str, asset_name: str) -> None:
    """Delete one asset from the release, by name.

    NOTE: do NOT delete via ``gh api DELETE
    repos/.../releases/assets/<id>`` with the id from
    ``gh release view --json assets``.  That listing is GraphQL-backed,
    so its ``id`` is the asset's GraphQL node id (``RA_kwDO...``), while
    the REST endpoint expects the numeric REST asset id.  Run #10 died
    exactly there: ``gh api ... DELETE .../assets/RA_kwDOWJwcQM4y2qz3``
    exited 1, so the pre-publish transfer cleanup failed and the
    release stayed a draft.  ``gh release delete-asset`` does the
    lookup itself and deletes by name, so no id shape is involved.
    One retry on a transient failure; a persistent failure raises
    naming the asset, so the run stops before publishing with
    transfer assets still attached.
    """
    last_error: subprocess.CalledProcessError | None = None
    for attempt in range(1, 3):
        try:
            run(
                [
                    "gh", "release", "delete-asset", tag, asset_name,
                    "--repo", repository,
                    "--yes",
                ]
            )
            return
        except subprocess.CalledProcessError as exc:
            last_error = exc
            if attempt < 2:
                time.sleep(5)
    detail = ""
    if last_error is not None:
        detail = ((last_error.stderr or "") or (last_error.stdout or "")).strip()
    raise RuntimeError(
        f"Failed to delete asset {asset_name} from release {tag}"
        + (f": {detail}" if detail else "")
    )


def list_asset_names(tag: str, repository: str) -> list[str]:
    """Asset names on the release; [] only when it does not exist.

    The single-fetch ``gh release view`` listing is cross-checked
    against the paginated assets endpoint (RC-A A1-F01): a mismatch
    raises instead of letting an unlisted asset — a transfer payload
    collect would never restore, or a VT-withheld APK the publish
    check would never see — pass silently.

    The cross-check is retried (AO2-X-06): a transient API failure
    must not decide the outcome.  Only after all
    ``ASSET_LIST_ATTEMPTS`` fail does the function degrade, and then
    it fails closed when truncation is possible: ``gh release view``
    returns at most ``VIEW_ASSET_LIMIT`` assets (GraphQL first:100),
    so a view listing of that size may be truncated and is refused;
    below the limit the view is complete by construction, so the view
    listing is used with a warning.
    """
    info = release_info(tag, repository)
    if info is None:
        return []
    view_names = [
        str(asset.get("name") or "") for asset in info.get("assets") or []
    ]
    paginated: list[str] | None = None
    last_error: ReleaseInfoError | None = None
    for attempt in range(1, ASSET_LIST_ATTEMPTS + 1):
        try:
            paginated = _paginated_asset_names(tag, repository)
            break
        except ReleaseInfoError as error:
            last_error = error
            if attempt < ASSET_LIST_ATTEMPTS:
                time.sleep(5 * attempt)
    if paginated is None:
        if len(view_names) >= VIEW_ASSET_LIMIT:
            raise ReleaseInfoError(
                f"Asset-listing cross-check unavailable for {tag} "
                f"({last_error}) and gh release view reports "
                f"{len(view_names)} asset(s), at the "
                f"{VIEW_ASSET_LIMIT}-asset limit where the view may be "
                "truncated. Refusing to act on a possibly incomplete "
                "listing."
            )
        print(
            f"::warning::Asset-listing cross-check unavailable for "
            f"{tag}: {last_error}. Using the gh release view listing.",
            flush=True,
        )
        return view_names
    if sorted(paginated) != sorted(view_names):
        raise ReleaseInfoError(
            f"Asset listing of release {tag} is inconsistent: the "
            f"paginated endpoint reports {len(paginated)} asset(s) "
            f"but gh release view reports {len(view_names)}. Refusing "
            "to act on a possibly incomplete listing."
        )
    return paginated


def download_asset(tag: str, repository: str, asset_name: str, destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    result = run(
        [
            "gh", "release", "download", tag,
            "--repo", repository,
            "--pattern", asset_name,
            "--dir", str(destination.parent),
            "--clobber",
        ],
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(
            f"Failed to download asset {asset_name} from {tag}: "
            + (result.stderr or result.stdout or "").strip()
        )
    downloaded = destination.parent / asset_name
    if downloaded != destination and downloaded.is_file():
        downloaded.replace(destination)
    if not destination.is_file():
        # `gh release download` exits non-zero when nothing matches, but
        # a zero exit with no file on disk must not slip through: run #9
        # showed that a silent empty restore fails the run far downstream
        # with a misleading error.
        raise RuntimeError(
            f"Downloaded asset {asset_name} from release {tag} but no file "
            f"appeared at {destination}"
        )


LAYOUTS: dict[str, dict[str, str]] = {
    # Layout used by build.yml jobs (identical to the old artifact layout).
    "build": {
        "apks": "all-apks",
        "build-results": "build-results",
        "download-results": "download-results",
        "vt-chunks": "vt-chunks",
        "base-inputs": "base-input-artifacts",
    },
    # Layout used by operations.yml rebuild-release-details, whose
    # generator reads details-input/{build,download,base}.
    "details": {
        "build-results": "details-input/build",
        "download-results": "details-input/download",
        "base-inputs": "details-input/base",
    },
}

GROUPS = ("apks", "build-results", "download-results", "vt-chunks", "base-inputs")


def collect_assets(
    tag: str,
    repository: str,
    root: Path,
    *,
    only: set[str] | None = None,
    layout: str = "build",
) -> dict[str, list[Path]]:
    """Download transfer + APK assets into a legacy artifact layout.

    ``only`` restricts which groups are fetched (default: all), so a
    reporting job does not download hundreds of MB of APKs just to read
    status files.  In the build layout, status files are additionally
    merged into ``failure-results/`` (the old ``*-status-*`` merged
    download) and base inputs are mirrored into ``base-apk-inputs/``
    (the persist job's second download location).  In the details
    layout, the consolidated ``virustotal_base_results.json`` asset is
    fetched to ``root`` as well.
    """
    dirs = LAYOUTS[layout]
    wanted = {
        group for group in GROUPS if group in dirs and (only is None or group in only)
    }
    names = list_asset_names(tag, repository)
    collected: dict[str, list[Path]] = {group: [] for group in GROUPS}
    if "apks" in wanted:
        # Invariant of the build job: the apk-sources upload precedes the
        # build, and the APK upload requires a successful build, so a draft
        # holding APKs always holds its apk-sources transfer asset.  Run #9
        # broke this: `gh release upload file#name` sets a label, not the
        # name, so the transfer assets landed under plain basenames and
        # collect silently restored only the APK.  Fail here, loudly,
        # instead of restoring unattributed APKs and failing downstream.
        apk_names = [name for name in names if name.endswith(".apk")]
        has_apk_sources = any(
            (parsed := parse_transfer_asset_name(name)) is not None
            and parsed[0] == KIND_APK_SOURCES
            for name in names
        )
        if apk_names and not has_apk_sources:
            raise RuntimeError(
                f"Draft release {tag} has {len(apk_names)} APK asset(s) but "
                "no ci-transfer-apk-sources asset. The build jobs' transfer "
                "uploads did not land under their transfer names, so "
                "per-app attribution is unavailable. Refusing to restore "
                "APKs without it."
            )
    # Every listed transfer asset in a wanted group must end up on disk at
    # its expected path.  Run #9's collect exited 0 having restored only
    # the APK: the transfer assets had been uploaded under their plain
    # basenames (gh's `file#label` sets a label, not the name), so the
    # name-based matching skipped them all silently and the run failed far
    # downstream with a misleading error.  Reconcile loudly instead.
    expected: dict[str, Path] = {}

    # apk-sources metadata first: provenance for the release notes.
    if "apks" in wanted:
        for name in names:
            parsed = parse_transfer_asset_name(name)
            if parsed and parsed[0] == KIND_APK_SOURCES:
                _, app, source, _ = parsed
                target = root / dirs["apks"] / f"apk-{app}-{source}" / "apk-sources.json"
                download_asset(tag, repository, name, target)
                expected[name] = target
    apk_asset_sources: dict[str, str] = {}
    apk_owner = (
        _apk_owners(root / dirs["apks"], apk_asset_sources)
        if "apks" in wanted
        else {}
    )
    restored: set[str] = set(expected)

    # Build-status records second, before any APK is attributed: the
    # provenance metadata CANNOT attribute final APKs (apk-sources.json
    # records the BASE apk's file name, never the signed output's), so
    # record_build_status.py writes the output names into the status
    # payload itself (`apk=` lines / `output_apks`).  Run #11 shipped a
    # published release whose summary still said "Successful: 0,
    # Failed: 1 - UNKNOWN" because every APK landed in unattributed/.
    if "apks" in wanted and "build-results" in wanted:
        for name in names:
            parsed = parse_transfer_asset_name(name)
            if not parsed or parsed[0] != KIND_BUILD_STATUS:
                continue
            _, app, source, filename = parsed
            target = root / dirs["build-results"] / filename
            download_asset(tag, repository, name, target)
            expected[name] = target
            restored.add(name)
            collected["build-results"].append(target)
            if layout == "build":
                merged = root / "failure-results" / filename
                merged.parent.mkdir(parents=True, exist_ok=True)
                if target.is_file():
                    merged.write_bytes(target.read_bytes())
            for output_name in _recorded_output_apks(target):
                # Registers both the recorded local name and the
                # GitHub-sanitized asset form (spaces -> dots); a
                # distinct recorded name sanitizing to an asset name
                # already claimed raises instead of overwriting.
                _register_apk_owner(
                    apk_owner, apk_asset_sources, output_name, (app, source)
                )

    for name in names:
        if not name or name == "virustotal-cache-v1.json":
            continue
        parsed = parse_transfer_asset_name(name)
        if parsed is not None:
            kind, app, source, filename = parsed
            if kind == KIND_APK_SOURCES or name in restored:
                continue
            group = {
                KIND_BUILD_STATUS: "build-results",
                KIND_DOWNLOAD_STATUS: "download-results",
                KIND_VT_REPORT: "vt-chunks",
                KIND_BASE_INPUT: "base-inputs",
            }.get(kind)
            if group is None or group not in wanted:
                continue
            if group == "vt-chunks":
                target = root / dirs[group] / f"{app}-{source}" / filename
            elif group == "base-inputs":
                target = root / dirs[group] / f"base-input-{app}-{source}" / filename
            else:
                target = root / dirs[group] / filename
            download_asset(tag, repository, name, target)
            expected[name] = target
            collected[group].append(target)
            if layout == "build" and group in ("build-results", "download-results"):
                merged = root / "failure-results" / filename
                merged.parent.mkdir(parents=True, exist_ok=True)
                if target.is_file():
                    merged.write_bytes(target.read_bytes())
            if layout == "build" and group == "base-inputs":
                mirror = root / "base-apk-inputs" / f"base-input-{app}-{source}" / filename
                mirror.parent.mkdir(parents=True, exist_ok=True)
                if target.is_file():
                    mirror.write_bytes(target.read_bytes())
            continue
        if name.endswith(".apk") and "apks" in wanted:
            owner = apk_owner.get(name)
            if owner is None:
                # Unknown APK asset (should not happen): keep it visible
                # rather than dropping it silently.
                target = root / dirs["apks"] / "unattributed" / name
            else:
                app, source = owner
                target = root / dirs["apks"] / f"apk-{app}-{source}" / name
            download_asset(tag, repository, name, target)
            collected["apks"].append(target)

    if layout == "details" and "virustotal_base_results.json" in names:
        download_asset(
            tag, repository, "virustotal_base_results.json",
            root / "virustotal_base_results.json",
        )
    if layout == "details" and "virustotal_exclusions.json" in names:
        # The generator reads the gate's decision from this path
        # (RC-E E-ARCH-2): the published release carries it as a
        # plain asset, and without it a rebuild would list withheld
        # apps as shipped.
        download_asset(
            tag, repository, "virustotal_exclusions.json",
            root / "virustotal_exclusions.json",
        )
    if layout == "details" and not collected["build-results"]:
        # A published release carries no ci-transfer-* assets —
        # finalization is required to delete them all before
        # publishing (RC-E E-ARCH-1) — so there are no build-status
        # payloads to restore.  The persistent input the rebuild can
        # actually use is the archive the original run committed:
        # release-details/<tag>/apps/<app>/variants/<source>/developer/
        # holds each variant's build-report.json and status files.
        restored = _restore_details_from_archive(tag, root, dirs)
        collected["build-results"].extend(restored)
        if not restored:
            print(
                "::warning::Rebuild collect found no build-status "
                f"transfer assets on release {tag} and no committed "
                f"archive under release-details/{tag}; the details "
                "generator will have no build reports.",
                flush=True,
            )
    missing = sorted(
        name for name, target in expected.items() if not target.is_file()
    )
    if missing:
        raise RuntimeError(
            f"Collect from draft release {tag} did not restore "
            f"{len(missing)} transfer asset(s): {', '.join(missing)}. "
            f"Expected them under {root}; release assets seen: "
            f"{', '.join(names)}"
        )
    unparsed = sorted(
        name for name in names
        if name.startswith(TRANSFER_PREFIX)
        and parse_transfer_asset_name(name) is None
    )
    if unparsed:
        raise RuntimeError(
            f"Draft release {tag} has transfer asset(s) whose names do not "
            "parse as ci-transfer-<kind>--<app>--<source>--<file>: "
            f"{', '.join(unparsed)}"
        )
    return collected


def _restore_details_from_archive(
    tag: str, root: Path, dirs: dict[str, str]
) -> list[Path]:
    """Rebuild details inputs from the committed release-details archive.

    Returns the build report files restored into the details layout's
    build-results directory (empty when no archive exists).
    """
    archive = root / "release-details" / tag / "apps"
    if not archive.is_dir():
        return []
    build_dir = root / dirs["build-results"]
    download_dir = root / dirs["download-results"]
    restored: list[Path] = []
    for report_path in sorted(archive.rglob("developer/build-report.json")):
        try:
            payload = json.loads(report_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(payload, dict):
            continue
        app = str(payload.get("app_name") or "")
        source = str(payload.get("source") or "")
        if not app or not source:
            continue
        developer = report_path.parent
        target = build_dir / f"{app}-{source}.json"
        build_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(report_path, target)
        restored.append(target)
        for archived_name, target_dir, suffix in (
            ("build-status.txt", build_dir, "build"),
            ("download-status.txt", download_dir, "download"),
        ):
            archived = developer / archived_name
            if archived.is_file():
                target_dir.mkdir(parents=True, exist_ok=True)
                shutil.copy2(
                    archived, target_dir / f"{app}-{source}-{suffix}.txt"
                )
    return restored


def _recorded_output_apks(status_path: Path) -> list[str]:
    """Output APK names recorded in a restored build-status payload.

    ``record_build_status.py`` writes ``apk=<name>`` lines into the
    status text and an ``output_apks`` list into the report JSON.
    Either form attributes the job's signed APK asset(s); a missing or
    unreadable payload simply yields no names.
    """
    if not status_path.is_file():
        return []
    if status_path.suffix == ".json":
        try:
            payload = json.loads(status_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return []
        if isinstance(payload, dict):
            return [
                str(item)
                for item in payload.get("output_apks") or []
                if isinstance(item, str) and item
            ]
        return []
    names: list[str] = []
    for line in status_path.read_text(
        encoding="utf-8", errors="replace"
    ).splitlines():
        if "<<EOF" in line:
            # Everything past the first heredoc marker is free-form
            # log text, not key=value fields (same rule as
            # prepare_release_assets.recorded_output_apks; the two
            # parsers must agree — AO-SCR-05).  A log line starting
            # with "apk=" must never attribute an asset.
            break
        if line.startswith("apk=") and line[4:].strip():
            names.append(line[4:].strip())
    return names


def _register_apk_owner(
    owners: dict[str, tuple[str, str]],
    asset_sources: dict[str, str],
    raw_name: str,
    owner: tuple[str, str],
) -> None:
    """Register one recorded APK name in the attribution map.

    Both the recorded (local) form and the GitHub-sanitized asset
    form become keys.  Two DISTINCT recorded names that sanitize to
    the same asset name would make attribution ambiguous — the later
    registration would silently overwrite the earlier one, and each
    name would satisfy the other's expected-set entries — so fail
    loudly instead.  ``asset_sources`` tracks, per sanitized asset
    name, the recorded name that claimed it.
    """
    base = Path(raw_name).name
    asset = github_asset_name(base)
    previous = asset_sources.get(asset)
    if previous is not None and previous != base:
        raise RuntimeError(
            "APK name collision: "
            f"{previous!r} and {base!r} both map to the GitHub asset "
            f"name {asset!r}; refusing to attribute release assets "
            "ambiguously."
        )
    asset_sources[asset] = base
    owners[base] = owner
    owners[asset] = owner


def _apk_owners(
    all_apks: Path, asset_sources: dict[str, str] | None = None
) -> dict[str, tuple[str, str]]:
    """Map APK file names to (app, source) from apk-sources metadata.

    Provenance entries name the BASE apk each build consumed, so this
    alone cannot attribute the signed outputs (see the build-status
    pre-pass in collect_assets); it remains as a fallback for any asset
    whose name does match a recorded file name.
    """
    owners: dict[str, tuple[str, str]] = {}
    if asset_sources is None:
        asset_sources = {}
    if not all_apks.is_dir():
        return owners
    for metadata_path in sorted(all_apks.rglob("apk-sources.json")):
        try:
            payload = json.loads(metadata_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(payload, list):
            continue
        for item in payload:
            if not isinstance(item, dict):
                continue
            app = str(item.get("app_name") or "").strip()
            source = str(item.get("patch_source") or "").strip()
            for key in ("apk", "path", "file", "filename"):
                value = str(item.get(key) or "").strip()
                if value:
                    _register_apk_owner(owners, asset_sources, value, (app, source))
    return owners


def remove_transfer_assets(tag: str, repository: str) -> list[str]:
    """Delete every transfer-only asset from the release; return removed names."""
    removed: list[str] = []
    for name in list_asset_names(tag, repository):
        if is_transfer_asset(name):
            delete_asset(tag, repository, name)
            removed.append(name)
    return removed


# Run tags are JST timestamps (scripts/generate_release_tag.py).  Only
# draft releases carrying such a tag can be a failed/cancelled run's
# leftover transfer hub; everything else (published releases, the
# functional cache drafts) must never be auto-deleted.
RUN_TAG_PATTERN = re.compile(r"^\d{4}\.\d{2}\.\d{2}\.\d{4}$")

# Belt-and-braces deny-list on top of the tag pattern: the cache drafts
# carry untagged-* tags, so the pattern already excludes them.
CACHE_RELEASE_TITLES = frozenset(
    {"Automated patch bundle cache", "Automated base APK cache"}
)

# Run tags are minute-granular and all runs share one draft namespace,
# so a young timestamp-tagged draft may be ANOTHER RUN STILL IN
# FLIGHT.  Only drafts at least this old can be a finished run's
# leftover; anything younger (or of unknown age) is kept.
#
# PREMISE (AO-SCR-07): no run can legitimately still be in flight
# after 24 hours — every job in build.yml carries a timeout whose
# worst-case sum is far below 24h, and GitHub cancels queued runs
# long before that.  If job timeouts ever grow toward this bound,
# raise it in step.
MIN_STALE_DRAFT_AGE = timedelta(hours=24)


def list_releases(repository: str) -> list[dict]:
    # --limit 1000 (AO-SCR-07): at 200, stale drafts older than the
    # 200 most recent releases fell outside the sweep's view forever.
    # 1000 is gh's accepted range for this command and covers years of
    # daily runs; the sweep only deletes timestamp-tagged drafts that
    # pass every other rail in is_stale_run_draft.
    result = run(
        [
            "gh", "release", "list",
            "--repo", repository,
            "--limit", "1000",
            "--json", "tagName,isDraft,name,createdAt",
        ]
    )
    payload = json.loads(result.stdout or "[]")
    return [item for item in payload if isinstance(item, dict)]


def delete_release(tag: str, repository: str) -> None:
    """Delete a release object by tag.

    ``--cleanup-tag`` is deliberately NOT passed: a never-published
    draft's tag ref only materializes on publish, and deleting git refs
    is not housekeeping's business.  Only the release object goes.
    """
    run(
        [
            "gh", "release", "delete", tag,
            "--repo", repository,
            "--yes",
        ]
    )


def _release_created_at(release: dict) -> datetime | None:
    raw = str(release.get("createdAt") or "").strip()
    if not raw:
        return None
    try:
        parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def is_stale_run_draft(
    release: dict, current_tag: str, *, now: datetime | None = None
) -> bool:
    """True only for another run's leftover transfer draft."""
    tag = str(release.get("tagName") or "")
    if tag == current_tag:
        return False
    if not release.get("isDraft"):
        return False
    if str(release.get("name") or "") in CACHE_RELEASE_TITLES:
        return False
    if RUN_TAG_PATTERN.match(tag) is None:
        return False
    created = _release_created_at(release)
    if created is None:
        # Unknown age: never delete what might be in flight.
        return False
    return (now or datetime.now(timezone.utc)) - created >= MIN_STALE_DRAFT_AGE


def cleanup_stale_drafts(
    current_tag: str, repository: str, *, now: datetime | None = None
) -> dict:
    """Delete previous runs' leftover transfer drafts.

    Housekeeping, never a gate: a failed listing aborts the sweep and
    a failed deletion is logged and skipped; the caller's build is
    unaffected either way.  This run's own draft is kept, published
    releases are kept, drafts younger than MIN_STALE_DRAFT_AGE are
    kept (they may belong to a run still in flight), and the
    functional cache drafts are kept (their untagged-* tags never
    match the run-tag pattern).
    """
    now = now or datetime.now(timezone.utc)
    summary: dict[str, list[str]] = {"deleted": [], "failed": []}
    for release in list_releases(repository):
        if not is_stale_run_draft(release, current_tag, now=now):
            continue
        tag = str(release.get("tagName") or "")
        try:
            delete_release(tag, repository)
        except Exception as exc:  # noqa: BLE001 - housekeeping
            print(f"::warning::Could not delete stale draft {tag}: {exc}")
            summary["failed"].append(tag)
            continue
        print(f"Deleted stale run draft: {tag}")
        summary["deleted"].append(tag)
    return summary


def publish_draft(tag: str, repository: str, *, title: str, notes_file: Path) -> None:
    run(
        [
            "gh", "release", "edit", tag,
            "--repo", repository,
            "--title", title,
            "--notes-file", str(notes_file),
            "--draft=false",
        ]
    )


def _env_tag_repository() -> tuple[str, str]:
    tag = os.getenv("RELEASE_TAG", "").strip()
    repository = os.getenv("GITHUB_REPOSITORY", "").strip()
    if not tag:
        raise RuntimeError("RELEASE_TAG is required")
    if not repository:
        raise RuntimeError("GITHUB_REPOSITORY is required")
    return tag, repository


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    ensure = sub.add_parser("ensure", help="Create or reuse the run's draft release")
    ensure.add_argument("--title", default="")

    upload = sub.add_parser("upload", help="Upload files as release assets")
    upload.add_argument("paths", nargs="+")
    upload.add_argument("--kind", default="")
    upload.add_argument("--app", default="")
    upload.add_argument("--source", default="")

    collect = sub.add_parser("collect", help="Download assets into the legacy layout")
    collect.add_argument("--root", default=".")
    collect.add_argument(
        "--only", default="",
        help="Comma-separated groups to fetch (default: all): " + ",".join(GROUPS),
    )
    collect.add_argument("--layout", default="build", choices=sorted(LAYOUTS))

    cleanup = sub.add_parser("remove-transfer-assets", help="Delete transfer-only assets")

    sweep = sub.add_parser(
        "cleanup-stale",
        help="Delete previous runs' leftover transfer drafts (never fatal)",
    )

    publish = sub.add_parser("publish", help="Publish the draft release")
    publish.add_argument("--title", required=True)
    publish.add_argument("--notes-file", required=True)

    args = parser.parse_args(argv)
    tag, repository = _env_tag_repository()

    if args.command == "ensure":
        title = args.title or f"Morphe AutoBuilds {tag}"
        ensure_draft(tag, repository, title=title)
        print(f"Draft release ready: {tag}")
    elif args.command == "upload":
        for raw in args.paths:
            path = Path(raw)
            asset_name = (
                transfer_asset_name(args.kind, args.app, args.source, path.name)
                if args.kind
                else path.name
            )
            upload_asset(tag, repository, path, asset_name=asset_name)
            print(f"Uploaded asset: {asset_name}")
    elif args.command == "collect":
        only = {item.strip() for item in args.only.split(",") if item.strip()} or None
        collected = collect_assets(
            tag, repository, Path(args.root), only=only, layout=args.layout
        )
        for kind, paths in collected.items():
            print(f"{kind}: {len(paths)} file(s)")
    elif args.command == "remove-transfer-assets":
        removed = remove_transfer_assets(tag, repository)
        print(f"Removed {len(removed)} transfer asset(s)")
    elif args.command == "cleanup-stale":
        # Housekeeping must never fail a build: report and exit 0.
        try:
            summary = cleanup_stale_drafts(tag, repository)
            print(
                "Stale draft cleanup: "
                f"{len(summary['deleted'])} deleted, "
                f"{len(summary['failed'])} failed"
            )
        except Exception as exc:  # noqa: BLE001 - housekeeping
            print(f"::warning::Stale draft cleanup skipped: {exc}")
    elif args.command == "publish":
        publish_draft(
            tag, repository, title=args.title, notes_file=Path(args.notes_file)
        )
        print(f"Published release: {tag}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
