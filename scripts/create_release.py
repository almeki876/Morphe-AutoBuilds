"""Publish the run's draft release and attach its VirusTotal SHA cache.

The release itself is created as a DRAFT at the start of the run (see
scripts/draft_release.py) and build jobs upload their APKs to it
directly, because Actions artifact storage quota was exhausted by large
APK artifacts (2026-12) while release assets are not quota-limited.  This step
finalizes that draft:

1. the VirusTotal gates prune withheld apps from the local asset set:
   first the base-APK gate, then — when the final scan ran — the
   final-APK gate, merged into the single exclusions file;
2. all publish inputs are validated and prepared, and the portable
   VirusTotal SHA cache, the SHA256SUMS digest file and the gate's
   exclusions file are attached (uploads are idempotent);
3. withheld apps' APK assets are deleted from the draft (they must never
   become public), and any locally built APK missing from the draft is
   uploaded (normally none: build jobs already uploaded theirs);
4. transfer-only assets (ci-transfer-*) are removed;
5. the draft's final state is re-verified, then the draft is published
   with the generated title and notes.

A published release with this tag is never overwritten: if the tag's
release exists and is not a draft, finalization RESUMES instead (see
resume_published_release) — it verifies the published release is the
complete product of finalization, re-reports the VT exclusions
(R7-B-02: a run killed after publish but before reporting left those
issues unfiled), and lets the run's persist step proceed.  It never
re-publishes the release or alters its content assets; the single
exception is deleting ci-transfer-* debris that was uploaded after
publishing (minute-granular tags can collide between runs; silently
overwriting a published release destroyed one before).
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

from scripts import draft_release, virustotal_gate
from scripts.export_virustotal_cache import export_cache


RELEASE_DIR = Path("release-apks")
VT_REPORT = Path("virustotal_base_results.json")
VT_REPORT_MD = Path("virustotal_base_results.md")
VT_INSPECTIONS = Path("virustotal_inspections.json")
VT_CACHE = Path("virustotal-cache-v1.json")
ARTIFACT_ROOT = Path("all-apks")
REPORT_ROOT = Path("build-results")
EXCLUSIONS_PATH = Path("virustotal_exclusions.json")
RECONCILE_EXCLUSIONS_PATH = Path("reconcile_exclusions.json")
SOURCE_TAGS_PATH = Path("source-tags.json")
RELEASE_NOTES = Path("release_notes.md")
SHA256SUMS = Path("SHA256SUMS.txt")

# Non-APK assets that are legitimately part of the published release
# besides the kept APKs themselves.  Anything else found on the draft
# at publish time is reported (but does not block publishing).
KNOWN_EXTRA_ASSETS = {
    VT_CACHE.name,
    SHA256SUMS.name,
    VT_REPORT.name,
    "virustotal_base_results.md",
    # Legacy: releases published before the final-APK VirusTotal
    # scan was abolished (2026-12-11) carry these; resume must not
    # refuse them as unexpected.  New drafts never produce them and
    # reconcile deletes them (they are not in _allowed_extra_assets).
    "virustotal_final_results.json",
    "virustotal_final_results.md",
    EXCLUSIONS_PATH.name,
    VT_INSPECTIONS.name,
    RECONCILE_EXCLUSIONS_PATH.name,
    SOURCE_TAGS_PATH.name,
}


def run(command: list[str], *, check: bool = True, timeout: float = 300) -> subprocess.CompletedProcess[str]:
    # Bounded (E7-L2): same rationale as draft_release.run — a
    # stalled `gh` call must not burn the whole 300-minute
    # create-release job.
    return subprocess.run(command, check=check, text=True, timeout=timeout)


def write_sha256sums(apks: list[Path], output: Path = SHA256SUMS) -> Path:
    """Write a ``sha256sum``-format digest file for the shipped APKs.

    Until now no hash of the *final* (patched, signed) APKs was
    published anywhere — the only published SHA-256 was the pre-patch
    base APK's, on the VirusTotal page — so users had no way to verify
    the integrity of what they downloaded.
    """
    lines = []
    for path in sorted(apks, key=lambda item: item.name):
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        # HQ-M-37: entries must name the file as users actually
        # download it — the GitHub-stored (sanitized) name.  Writing
        # the raw local name (spaces and all) made `sha256sum -c`
        # report "no such file" for exactly the APKs whose names
        # needed sanitizing, defeating the file's purpose.
        lines.append(f"{digest}  {draft_release.github_asset_name(path.name)}")
    output.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return output


def parse_sha256sums(text: str, *, origin: str) -> dict[str, str]:
    """Parse SHA256SUMS content strictly: stored name -> digest.

    Duplicate entries and entries that collide AFTER sanitization
    raise instead of silently overwriting each other in a dict
    (HQ-L-24): two distinct files sanitizing to one stored name
    used to verify as a single entry, so one of them was never
    actually checked.
    """
    listed: dict[str, str] = {}
    seen_raw: set[str] = set()
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            raise RuntimeError(
                f"SHA256SUMS ({origin}) has a malformed line: {line!r}"
            )
        digest, name = parts
        name = name.lstrip("*")
        if name in seen_raw:
            raise RuntimeError(
                f"SHA256SUMS ({origin}) lists {name!r} more than "
                "once; refusing to verify against a duplicated "
                "integrity record."
            )
        seen_raw.add(name)
        stored = draft_release.github_asset_name(name)
        if stored in listed:
            raise RuntimeError(
                f"SHA256SUMS ({origin}) has entries colliding on "
                f"the stored name {stored!r}; refusing to verify "
                "an ambiguous integrity record."
            )
        listed[stored] = digest.casefold()
    return listed


def verify_apk_digests_against_sums(
    tag: str, repository: str, sums_path: Path = SHA256SUMS
) -> None:
    """Pre-publish digest verification of EVERY kept APK (HQ-H-32).

    sync_kept_apks used to be the last word on APK bytes, and the
    final gate then checked APKs by NAME only — a corrupted upload
    or a same-name replacement between sync and publish shipped
    unverified.  This re-reads the stored digests from GitHub after
    the sync and requires every APK listed in SHA256SUMS (the file
    about to be published) to be present with exactly that digest,
    and no unlisted APK to be attached.
    """
    listed = parse_sha256sums(
        sums_path.read_text(encoding="utf-8"), origin=str(sums_path)
    )
    records = dict(draft_release.list_asset_records(tag, repository))
    remote_apks = {name for name in records if name.endswith(".apk")}
    if set(listed) != remote_apks:
        raise RuntimeError(
            f"SHA256SUMS lists {sorted(listed)} but draft {tag} "
            f"carries APK asset(s) {sorted(remote_apks)}; refusing "
            "to publish an APK set that does not match its "
            "integrity record (HQ-H-32)."
        )
    for name, digest in sorted(listed.items()):
        remote = records.get(name)
        if remote != f"sha256:{digest}":
            raise RuntimeError(
                f"APK {name} on draft {tag} has stored digest "
                f"{remote or '<none>'} but SHA256SUMS claims "
                f"sha256:{digest}; the bytes that would ship are "
                "not the verified bytes. Refusing to publish."
            )


def verify_remote_integrity(
    tag: str,
    repository: str,
    files: dict[str, Path],
    *,
    records: dict[str, str] | None = None,
) -> None:
    """Prove the integrity assets on the draft match the local bytes.

    SHA256SUMS, the VirusTotal cache, the gate's exclusions file and
    the consolidated base report are the release's integrity record.
    Nothing else in the publish path compares bytes after upload: a
    corrupted-but-"successful" upload would publish digests that do
    not describe the shipped files — or a release with no SHA256SUMS
    at all (C4-12).  Every listed asset must be present on the draft,
    and the digest GitHub stored for it (the REST assets endpoint's
    ``sha256:`` field, the same source update_tool_manifest.py treats
    as authoritative) must equal the local file's SHA-256.  A missing
    asset, a missing digest, or a mismatch all fail closed.
    """
    if records is None:
        records = dict(draft_release.list_asset_records(tag, repository))
    for name, path in sorted(files.items()):
        if name not in records:
            raise RuntimeError(
                f"Integrity asset {name} is missing from draft "
                f"release {tag}; refusing to publish without it."
            )
        remote_digest = records[name]
        local_digest = "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()
        if remote_digest != local_digest:
            raise RuntimeError(
                f"Integrity asset {name} on draft release {tag} has "
                f"stored digest {remote_digest or '<none>'} but the "
                f"local file hashes to {local_digest}; the upload "
                "does not match the bytes that were verified locally. "
                "Refusing to publish."
            )


def sync_kept_apks(
    tag: str,
    repository: str,
    apks: list[Path],
    *,
    records: dict[str, str] | None = None,
    failures: list[tuple[Path, Exception]] | None = None,
) -> tuple[list[str], list[str]]:
    """Bring the draft's kept APK assets in line with the local bytes.

    W2-40 (remainder of the AO-SCR-08 fix): finalization used to
    re-upload every kept APK unconditionally with ``--clobber`` —
    at full-build scale that is ~90 large uploads duplicating what
    the build jobs had already uploaded minutes earlier.  A kept
    APK whose stored digest (the REST assets endpoint's ``sha256:``
    field, via ``list_asset_records``) already equals the local
    file's SHA-256 is kept in place; only a missing, digest-less or
    mismatching asset is (re-)uploaded.  The AO-SCR-08 invariant is
    unchanged — the published bytes are the local bytes SHA256SUMS
    was computed from — because an asset is skipped only on a proven
    digest match, and ``list_asset_records`` fails closed when the
    digest listing itself is unavailable.

    Returns ``(kept_in_place, uploaded)`` asset names.

    C-1 (audit ledger 2026-12-11 #7): ONE call syncs every kept
    APK against ONE asset listing.  The caller may pass the
    ``records`` it already listed (names + digests are reused, no
    re-list per APK -- the per-APK re-list was a root cause of the
    publish-time rate-limit exhaustion at ~90 APKs).  When
    ``failures`` is given, a per-file upload failure is collected
    there instead of raised, so one leg's failure excludes only
    that leg while the rest still sync in the same pass.
    """
    if records is None:
        records = dict(draft_release.list_asset_records(tag, repository))
    kept_in_place: list[str] = []
    uploaded: list[str] = []
    to_upload: list[Path] = []
    for path in apks:
        stored_name = draft_release.github_asset_name(path.name)
        local_digest = "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()
        if records.get(stored_name) == local_digest:
            kept_in_place.append(path.name)
            print(f"Kept APK asset already on draft (digest match): {path.name}")
            continue
        to_upload.append(path)
    if to_upload:
        # One gh invocation for every APK that needs (re)upload;
        # a batch failure falls back to per-file so one leg's
        # failure still excludes only that leg.
        try:
            draft_release.upload_assets(
                tag, repository, [(path, None) for path in to_upload]
            )
        except Exception as batch_error:  # noqa: BLE001 - fallback
            if len(to_upload) == 1 and failures is None:
                raise
            print(
                f"::warning::Batch APK upload failed ({batch_error}); "
                "retrying per file."
            )
            for path in to_upload:
                try:
                    draft_release.upload_asset(tag, repository, path)
                except Exception as error:  # noqa: BLE001 - per-leg
                    if failures is None:
                        raise
                    failures.append((path, error))
                    continue
                uploaded.append(path.name)
                print(f"Uploaded APK asset to draft: {path.name}")
        else:
            for path in to_upload:
                uploaded.append(path.name)
                print(f"Uploaded APK asset to draft: {path.name}")
    return kept_in_place, uploaded


def verify_ready_to_publish(
    tag: str,
    repository: str,
    keep_names: set[str],
    integrity_files: dict[str, Path] | None = None,
    allowed_extras: set[str] | None = None,
) -> set[str]:
    """Re-read the draft immediately before publishing (RC-02/R-05).

    The asset set captured at the start of finalization is stale by
    now: this re-check requires that the release is still a draft,
    that no transfer asset survived cleanup (including ones whose
    names do not parse, which the remover skips), that no withheld or
    otherwise unexpected APK is attached, and that every APK we mean
    to ship is actually there.  When ``integrity_files`` is given,
    each of those assets must additionally be present on the draft
    with a stored digest matching the local file (C4-12).

    Returns the verified stored asset-name set, so the caller can
    require the published release to carry exactly that set
    (emergency HQ 2026-12-11 #10).
    """
    info = draft_release.release_info(tag, repository, fresh=True)
    if info is None:
        raise RuntimeError(
            f"Draft release {tag} could not be re-read before publishing."
        )
    if not info.get("isDraft"):
        raise RuntimeError(
            f"Release {tag} is no longer a draft; refusing to publish "
            "over an already-published release."
        )
    # Asset names/digests come from the paginated records listing
    # (which fails closed on an incomplete listing), and every comparison
    # happens in the GitHub-stored form: keep_names are local file
    # names that may contain spaces (Discord's "351.11 - Stable"),
    # while the draft holds the sanitized form.  Comparing raw forms
    # here was the publish leg of the run-#12 failure class — the kept
    # APK looked "missing", and the withheld deletion below would
    # have targeted a name that does not exist on the draft.
    # C-1: one listing carries both names and digests; the old
    # shape listed names, then re-listed records inside
    # verify_remote_integrity.
    records = dict(
        draft_release.list_asset_records(tag, repository, fresh=True)
    )
    names = set(records)
    keep_stored = {draft_release.github_asset_name(name) for name in keep_names}
    # Leftover definition aligned with the remover (HQ-M-31): any
    # prefix-carrying name blocks — EXCEPT a kept APK whose file
    # name happens to start with the prefix (HQ-L-22), which is a
    # payload asset, not a transfer asset.
    leftover = sorted(
        name
        for name in names
        if name.startswith(draft_release.TRANSFER_PREFIX)
        and name not in keep_stored
    )
    if leftover:
        raise RuntimeError(
            "Transfer asset(s) are still attached to the draft and "
            f"would become public: {', '.join(leftover)}. Refusing to "
            "publish."
        )
    leaked = sorted(
        name
        for name in names
        if name.endswith(".apk") and name not in keep_stored
    )
    if leaked:
        raise RuntimeError(
            "APK asset(s) outside the VirusTotal-approved set are "
            f"attached to the draft: {', '.join(leaked)}. Refusing to "
            "publish."
        )
    missing = sorted(keep_stored - names)
    if missing:
        raise RuntimeError(
            "APK asset(s) approved for release are missing from the "
            f"draft: {', '.join(missing)}. Refusing to publish."
        )
    if integrity_files:
        missing_integrity = sorted(set(integrity_files) - names)
        if missing_integrity:
            raise RuntimeError(
                "Integrity asset(s) are missing from the draft and "
                f"the release would publish without them: "
                f"{', '.join(missing_integrity)}. Refusing to publish."
            )
        verify_remote_integrity(tag, repository, integrity_files, records=records)
    # Exact-set verification (re-audit B-4): when the caller fixed
    # the integrity set, a KNOWN extra outside that set is stale
    # evidence from another context (an old inspections file, a
    # final report from a scan-disabled run) and must not ship on
    # the strength of being a familiar name.  Only an explicit
    # allowed_extras set exempts a name; without an integrity set
    # (the standalone CLI publish) the historical known-extra
    # exemption stands.
    if allowed_extras is not None:
        exempt = set(allowed_extras)
    elif integrity_files:
        exempt = set()
    else:
        exempt = KNOWN_EXTRA_ASSETS
    extras = sorted(
        names - keep_stored - exempt - set(integrity_files or {})
    )
    if extras:
        # Not a warning (RC-C R-A1): this is the last check before
        # the assets become public, and an asset nobody accounted for
        # must not ship on the strength of a log line.
        raise RuntimeError(
            "Unexpected non-APK asset(s) are attached to the draft "
            f"and would be published with {tag}: {', '.join(extras)}. "
            "Refusing to publish."
        )
    return names


PERSIST_INPUTS_DIR = Path("persist-inputs")
BASE_INPUTS_DIR = Path("base-apk-inputs")
# Explicit excluded-pair hand-off written by
# check_release_assets (PDCA P-02), merged with the VT-withheld
# pairs into the persist snapshot below.
EXCLUDED_PAIRS_PATH = Path("excluded-pairs.json")


def _snapshot_excluded_pairs() -> None:
    """Write persist-inputs/excluded-pairs.json (PDCA P-02).

    Merges the asset check's explicit excluded set (unreported,
    corrupt, upload-incomplete and unproven legs -- the ones the
    persist snapshot alone cannot always name) with the
    VirusTotal-withheld pairs from the gate's exclusions file,
    in the receiver's format: a JSON list of
    {"app_name", "source"} objects, which
    save_successful_state.excluded_pairs() reads from the
    snapshot and fails closed on when corrupt.  A corrupt
    hand-off file raises here rather than silently dropping the
    excluded set; the snapshot callers surface that loudly.
    """
    pairs: set[tuple[str, str]] = set()
    if EXCLUDED_PAIRS_PATH.is_file():
        try:
            items = json.loads(
                EXCLUDED_PAIRS_PATH.read_text(encoding="utf-8")
            )
        except (OSError, ValueError) as error:
            raise RuntimeError(
                f"Excluded-pair hand-off {EXCLUDED_PAIRS_PATH} is "
                f"corrupt ({error}); refusing to snapshot persist "
                "inputs without the excluded-leg set (PDCA P-02)."
            ) from error
        if not isinstance(items, list):
            raise RuntimeError(
                f"Excluded-pair hand-off {EXCLUDED_PAIRS_PATH} "
                "is not a JSON list; refusing to snapshot "
                "persist inputs without the excluded-leg set "
                "(PDCA P-02)."
            )
        for item in items:
            if isinstance(item, dict):
                app = str(item.get("app_name") or "")
                source = str(item.get("source") or "")
            else:
                app = source = ""
            if not app or not source:
                raise RuntimeError(
                    f"Excluded-pair hand-off {EXCLUDED_PAIRS_PATH} "
                    f"contains a malformed pair {item!r}; "
                    "refusing to snapshot persist inputs "
                    "(PDCA P-02)."
                )
            pairs.add((app, source))
    if EXCLUSIONS_PATH.is_file():
        try:
            payload = json.loads(
                EXCLUSIONS_PATH.read_text(encoding="utf-8")
            )
        except (OSError, ValueError):
            payload = None
        if isinstance(payload, dict):
            for item in payload.get("exclusions") or []:
                if isinstance(item, dict):
                    app = str(item.get("app_name") or "")
                    source = str(item.get("source") or "")
                    if app and source:
                        pairs.add((app, source))
    PERSIST_INPUTS_DIR.mkdir(parents=True, exist_ok=True)
    (PERSIST_INPUTS_DIR / EXCLUDED_PAIRS_PATH.name).write_text(
        json.dumps(
            [
                {"app_name": app, "source": source}
                for app, source in sorted(pairs)
            ],
            ensure_ascii=False,
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )


def snapshot_persist_inputs() -> Path:
    """Assemble the persist job's inputs BEFORE anything is published.

    The workflow used to snapshot these after this script published
    (RC-E E-ARCH-5): a job that died between publish and snapshot —
    or a snapshot step skipped because a later step failed — left a
    fully published release whose state never advanced, and no
    recovery exists because re-running finalization refuses a
    published release.  Assembling the directory here, pre-publish,
    means the only remaining workflow duty is saving it to the cache.
    Outside GitHub Actions there is no persist job, so nothing is
    assembled (same gate save_successful_state uses for publishing).
    """
    if os.getenv("GITHUB_ACTIONS", "").lower() != "true":
        return PERSIST_INPUTS_DIR
    if PERSIST_INPUTS_DIR.exists():
        shutil.rmtree(PERSIST_INPUTS_DIR)
    if REPORT_ROOT.is_dir():
        shutil.copytree(REPORT_ROOT, PERSIST_INPUTS_DIR / "build-results")
    if BASE_INPUTS_DIR.is_dir():
        for manifest in sorted(BASE_INPUTS_DIR.rglob("manifest.json")):
            relative = manifest.relative_to(BASE_INPUTS_DIR)
            target = PERSIST_INPUTS_DIR / "base-apk-inputs" / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(manifest, target)
    if EXCLUSIONS_PATH.is_file():
        PERSIST_INPUTS_DIR.mkdir(parents=True, exist_ok=True)
        shutil.copy2(EXCLUSIONS_PATH, PERSIST_INPUTS_DIR / EXCLUSIONS_PATH.name)
    # W2-01: the collected per-leg provider outcomes ride the same
    # snapshot so the persist job can merge them into the committed
    # provider-health state.
    outcomes_dir = Path("provider-outcomes")
    if outcomes_dir.is_dir():
        shutil.copytree(outcomes_dir, PERSIST_INPUTS_DIR / "provider-outcomes")
    # PDCA P-02: the explicit excluded-pair hand-off rides the
    # snapshot so persist never advances an excluded leg.
    _snapshot_excluded_pairs()
    # Committed-state files this job updated (VT usage ledger,
    # signer registry) ride the snapshot from here, not only via
    # the workflow's augment copy: on 2027-01-01 the fold landed
    # (+46) but both commit paths lost it, and a snapshot that
    # depends on a later workflow step copying these files is one
    # skipped step away from the same silent loss.
    for name in ("virustotal-api-usage.json", "signer-observations.json"):
        source = Path(name)
        if source.is_file():
            PERSIST_INPUTS_DIR.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, PERSIST_INPUTS_DIR / name)
    return PERSIST_INPUTS_DIR


class ExclusionReportError(RuntimeError):
    """Filing the VT-exclusion tracking issues failed (B-7)."""


def _report_exclusions(
    expected_tag: str = "",
    expected_count: int | None = None,
) -> None:
    """File one tracking issue per VT-excluded pair (RC-B B-03).

    B-7 (audit ledger 2026-12-11 #10): a filing failure used to
    degrade to a ``::warning::`` and the excluded apps stayed
    excluded silently -- exactly the failure this reporter exists
    to prevent.  It now raises ExclusionReportError; callers after
    publishing let it fail the job (published=true is already
    recorded, and persist gates on that output, not job success),
    and callers on an already-failing path name both failures.
    Gated on GitHub Actions like the state publisher: outside CI
    there is no tracker to report to, and invoking gh from unit
    tests would poison the reporter's process-wide issue cache.

    B-5: the caller passes the tag (and, when it knows it, the
    withheld count) so the reporter loads the exclusions file
    strictly -- a missing/corrupt/tag- or count-mismatched file
    raises instead of reporting zero exclusions green.
    """
    if os.getenv("GITHUB_ACTIONS", "").lower() != "true":
        return
    body_file = Path("build-failure-issue.md")
    body_existed = body_file.exists()
    try:
        from scripts import report_virustotal_exclusions

        report_virustotal_exclusions.report(
            EXCLUSIONS_PATH,
            expected_tag=expected_tag,
            expected_count=expected_count,
        )
    except Exception as error:  # noqa: BLE001 - B-7: surface it
        raise ExclusionReportError(
            f"Could not file VirusTotal exclusion issue(s): {error}. "
            "The excluded app(s) have no tracking issue; re-run "
            "finalization (resume re-reports) or file manually."
        ) from error
    finally:
        # report_build_failure._publish stages its body in the cwd;
        # do not leave that staging file behind.
        if not body_existed and body_file.exists():
            body_file.unlink()


def _report_exclusions_on_failure_path(
    expected_tag: str = "",
    expected_count: int | None = None,
) -> str:
    """Report exclusions without masking the failure already raised.

    Returns a suffix naming a reporting failure (B-7) to append to
    the caller's error, or "" when reporting succeeded.
    """
    try:
        _report_exclusions(expected_tag, expected_count)
    except ExclusionReportError as error:
        print(f"::error::{error}")
        return f" Additionally: {error}"
    return ""


def _verify_published_apk_digests(
    tag: str, repository: str, apk_names: set[str]
) -> None:
    """Cross-check a published release's APKs against its SHA256SUMS.

    The SHA256SUMS asset is downloaded from the release itself and
    parsed strictly: it must list exactly the attached APK set, and
    each APK's stored digest (the REST ``sha256:`` record, the same
    source verify_remote_integrity trusts) must equal the listed
    digest.  Any gap means the published bytes are not the verified
    bytes.
    """
    import tempfile

    with tempfile.TemporaryDirectory(prefix="resume-sums-") as directory:
        sums_path = Path(directory) / SHA256SUMS.name
        draft_release.download_asset(tag, repository, SHA256SUMS.name, sums_path)
        stored_listed = parse_sha256sums(
            sums_path.read_text(encoding="utf-8"),
            origin=f"release {tag}",
        )
    if set(stored_listed) != apk_names:
        raise RuntimeError(
            f"SHA256SUMS on release {tag} lists "
            f"{sorted(stored_listed)} but the release carries "
            f"{sorted(apk_names)}; the published set does not match "
            "its integrity record. Refusing to resume; investigate "
            "manually."
        )
    records = dict(draft_release.list_asset_records(tag, repository))
    for name, digest in sorted(stored_listed.items()):
        remote = records.get(name)
        if remote != f"sha256:{digest}":
            raise RuntimeError(
                f"APK {name} on release {tag} has stored digest "
                f"{remote or '<none>'} but SHA256SUMS claims "
                f"sha256:{digest}; the published bytes are not the "
                "verified bytes. Refusing to resume."
            )


def _exclusions_name_tag(path: Path, tag: str) -> bool:
    """Whether ``path`` is a readable exclusions file for ``tag``."""
    if not path.is_file():
        return False
    try:
        virustotal_gate.load_exclusions(path, expected_tag=tag, strict=True)
    except Exception:  # noqa: BLE001 - any defect means "not this release"
        return False
    return True


def _resume_snapshot_persist_inputs(tag: str, repository: str) -> None:
    """Assemble the persist snapshot for a resumed run (audit M-2).

    A re-run's workspace is fresh: collect restored nothing (the
    transfer assets were deleted at finalization), so the plain
    snapshot would be empty and persistence would silently depend on
    the original attempt's cache entry.  Assemble what exists
    locally, then recover the exclusions file — the one input the
    persist gate cannot reconstruct — from the published release
    itself.  If no build results are available from any source, say
    so loudly: the persist job will then rely on the original
    attempt's cache snapshot, and if that is gone too, its own gate
    fails by name rather than advancing state blindly.
    """
    snapshot = snapshot_persist_inputs()
    exclusions_copy = snapshot / EXCLUSIONS_PATH.name
    # A stale/placeholder exclusions file in the fresh workspace
    # (2026-12-27: a tracked empty-tag copy) must not suppress
    # recovery: the snapshot copy is only trustworthy when it
    # names this release.  Anything else is replaced by the
    # published release's own exclusions asset, strictly checked
    # before it lands so a bad download cannot poison the snapshot.
    if not _exclusions_name_tag(exclusions_copy, tag):
        snapshot.mkdir(parents=True, exist_ok=True)
        recovered = snapshot / f".{EXCLUSIONS_PATH.name}.recovered"
        try:
            draft_release.download_asset(
                tag, repository, EXCLUSIONS_PATH.name, recovered
            )
            virustotal_gate.load_exclusions(
                recovered, expected_tag=tag, strict=True
            )
            recovered.replace(exclusions_copy)
            print(
                "Recovered the exclusions file from the published "
                "release into the persist snapshot."
            )
        except Exception as error:  # noqa: BLE001 - reported, not fatal here
            recovered.unlink(missing_ok=True)
            print(
                "::warning::Could not recover the exclusions file "
                f"from release {tag}: {error}"
            )
    if os.getenv("GITHUB_ACTIONS", "").lower() == "true":
        results_dir = snapshot / "build-results"
        if not (results_dir.is_dir() and any(results_dir.glob("*.json"))):
            print(
                "::warning::No build results are available in this "
                "re-run's workspace; state persistence for this run "
                "depends on the original attempt's persist-inputs "
                "cache entry. If that entry no longer exists, advance "
                "the state manually — it will NOT be guessed."
            )


def _repair_published_sha256sums(
    tag: str,
    repository: str,
    apk_names: set[str],
    *,
    excluded_apk_names: set[str] | None = None,
) -> bool:
    """Recompute and re-upload SHA256SUMS when it disagrees (HQ-M-38).

    Resume used to only VERIFY the published sums: a release
    published with wrong sums (see HQ-H-32) could never be fixed by
    re-running — manual intervention was the only exit.  The stored
    APK digests (REST records) are the ground truth for the shipped
    bytes; when the published sums file disagrees with them in set
    or digest, a corrected file is generated from those records and
    uploaded, and the caller re-verifies.  Returns True when a
    repair was uploaded.  A missing stored digest is NOT repaired
    over — that is unverifiable, not merely wrong, and raises via
    the caller's verification.

    PDCA P-10: the caller verifies the VirusTotal decision for
    the published set BEFORE any repair, and a sums file that
    lists a VT-excluded APK is never repaired over -- rewriting
    it would erase the evidence that an excluded APK was part of
    the approved set.  That inconsistency raises instead.
    """
    import tempfile

    records = dict(draft_release.list_asset_records(tag, repository))
    expected: dict[str, str] = {}
    for name in sorted(apk_names):
        remote = records.get(name)
        if not remote or not remote.startswith("sha256:"):
            return False
        expected[name] = remote[len("sha256:"):].casefold()
    with tempfile.TemporaryDirectory(prefix="resume-repair-") as directory:
        sums_path = Path(directory) / SHA256SUMS.name
        try:
            draft_release.download_asset(
                tag, repository, SHA256SUMS.name, sums_path
            )
            current = parse_sha256sums(
                sums_path.read_text(encoding="utf-8"),
                origin=f"release {tag}",
            )
        except Exception:  # noqa: BLE001 - unreadable sums = needs repair
            current = {}
        if current == expected:
            return False
        leaked = sorted(set(current) & (excluded_apk_names or set()))
        if leaked:
            raise RuntimeError(
                f"SHA256SUMS on release {tag} lists VirusTotal-"
                f"excluded APK(s) {', '.join(leaked)}; refusing "
                "to repair the integrity record over that "
                "evidence. Investigate manually (PDCA P-10)."
            )
        if set(current) != set(expected):
            print(
                f"::warning::SHA256SUMS on release {tag} lists "
                f"{sorted(current)} but the published APK set is "
                f"{sorted(expected)}; repairing from the stored "
                "digests after VirusTotal verification."
            )
        corrected = Path(directory) / "SHA256SUMS.txt"
        corrected.write_text(
            "".join(
                f"{digest}  {name}\n" for name, digest in sorted(expected.items())
            ),
            encoding="utf-8",
        )
        # Upload via a draft-state bypass is impossible (uploads now
        # refuse non-draft targets, HQ-H-29) — the repair therefore
        # uses gh directly: this is the ONE sanctioned exception,
        # repairing a published release's integrity record at
        # resume time, with contents derived from server-side
        # digests and re-verified by the caller.
        run(
            [
                "gh", "release", "upload", tag, str(corrected),
                "--repo", repository,
                "--clobber",
            ]
        )
        print(
            f"Repaired SHA256SUMS on release {tag} from the stored "
            "APK digests (HQ-M-38)."
        )
        return True


def _verify_resume_integrity_contents(
    tag: str, repository: str, asset_names: set[str]
) -> dict[str, Any]:
    """Content-check the resume path's integrity assets (HQ-H-34).

    Presence alone is not verification: the exclusions file and
    the base report must PARSE as the JSON documents the
    persist/reporting steps will consume.  Returns the parsed
    payloads by asset name for the VirusTotal re-verification.

    PDCA P-10: the VT cache joins the check only when present.
    The publish side attaches it only when the export produced
    entries (count > 0) and the Markdown only when it exists, so
    requiring either here made a legitimately published release
    permanently unresumable -- the asymmetry this fixes.  A
    present-but-corrupt cache still refuses.
    """
    import tempfile

    json_assets = [EXCLUSIONS_PATH.name, VT_REPORT.name]
    if VT_CACHE.name in asset_names:
        json_assets.append(VT_CACHE.name)
    payloads: dict[str, Any] = {}
    with tempfile.TemporaryDirectory(prefix="resume-integrity-") as directory:
        root = Path(directory)
        for name in json_assets:
            target = root / name
            draft_release.download_asset(tag, repository, name, target)
            try:
                payload = json.loads(target.read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                raise RuntimeError(
                    f"Integrity asset {name} on release {tag} does "
                    f"not parse as JSON ({exc}); refusing to resume "
                    "against a corrupt integrity record (HQ-H-34)."
                ) from exc
            if not isinstance(payload, (dict, list)):
                raise RuntimeError(
                    f"Integrity asset {name} on release {tag} has "
                    "an unexpected JSON shape; refusing to resume "
                    "(HQ-H-34)."
                )
            payloads[name] = payload
    # Patched APKs are not VirusTotal-inspected (owner decision
    # 2026-12-11); no final-scan report is required here.  The
    # base report is in the required integrity set checked by the
    # caller.
    return payloads


def _verify_resume_vt_decision(
    tag: str,
    apk_names: set[str],
    payloads: dict[str, Any],
) -> set[str]:
    """Re-derive the VT decision for a published set (PDCA P-10).

    Resume used to check only that the exclusions file and VT
    report parsed as JSON, then repaired SHA256SUMS to match
    whatever APKs were published -- so a set that wrongly
    included a VT-excluded pair was verified as consistent and
    state persistence advanced over it.  Now the published set
    must re-prove itself against the release's own record:

    * the exclusions file must name this tag (strict), and no
      published APK may belong to an excluded pair or be named
      in the exclusions;
    * the VT report's provenance must be complete and name this
      tag (the run/attempt are the original run's by
      construction, exactly as on resume-from-draft);
    * every published APK's pair must have at least one report
      entry, every entry for the pair must recompute to a
      passing verdict, and no scan failure may name the pair.

    Returns the excluded APK names from the exclusions file, for
    the SHA256SUMS repair guard.  Any gap raises: an unverifiable
    published set is investigated manually, never ratified.
    """
    exclusions_payload = payloads.get(EXCLUSIONS_PATH.name)
    if not isinstance(exclusions_payload, dict) or str(
        exclusions_payload.get("release_tag") or ""
    ) != tag:
        raise RuntimeError(
            f"Exclusions file on release {tag} does not name this "
            "tag; refusing to resume against another release's "
            "VirusTotal decision (PDCA P-10)."
        )
    items = exclusions_payload.get("exclusions")
    if not isinstance(items, list) or not all(
        isinstance(item, dict) for item in items
    ):
        raise RuntimeError(
            f"Exclusions file on release {tag} has no exclusions "
            "list of objects; refusing to resume (PDCA P-10)."
        )
    excluded_pairs: set[tuple[str, str]] = set()
    excluded_apk_names: set[str] = set()
    for item in items:
        app = str(item.get("app_name") or "")
        source = str(item.get("source") or "")
        if app and source:
            excluded_pairs.add((app, source))
        for name in item.get("apk_files") or []:
            if isinstance(name, str) and name:
                excluded_apk_names.add(
                    draft_release.github_asset_name(name)
                )
    report = payloads.get(VT_REPORT.name)
    provenance = report.get("provenance") if isinstance(report, dict) else None
    if (
        not isinstance(provenance, dict)
        or str(provenance.get("release_tag") or "") != tag
        or not str(provenance.get("run_id") or "")
        or not str(provenance.get("run_attempt") or "")
    ):
        raise RuntimeError(
            f"VirusTotal report on release {tag} has no complete "
            "provenance naming this tag; refusing to resume "
            "against unverifiable verdicts (PDCA P-10)."
        )
    results = [
        item for item in report.get("results") or []
        if isinstance(item, dict)
    ]
    failures = [
        item for item in report.get("failures") or []
        if isinstance(item, str)
    ]
    for name in sorted(apk_names):
        pair = virustotal_gate.final_file_pair(name)
        if pair is None:
            raise RuntimeError(
                f"Published APK {name} on release {tag} cannot "
                "be attributed to an (app, source) pair, so no "
                "VirusTotal verdict can cover it. Refusing to "
                "resume; investigate manually (PDCA P-10)."
            )
        if pair in excluded_pairs or name in excluded_apk_names:
            raise RuntimeError(
                f"Published APK {name} on release {tag} belongs "
                f"to {pair[0]} ({pair[1]}), which the release's "
                "own exclusions file withheld. Refusing to "
                "ratify the published set; investigate manually "
                "(PDCA P-10)."
            )
        matched = [
            item for item in results
            if virustotal_gate.file_matches_pair(
                str(item.get("file") or ""), pair[0], pair[1]
            )
        ]
        matched_failures = [
            item for item in failures
            if virustotal_gate.file_matches_pair(item, pair[0], pair[1])
        ]
        # compute_exclusions is the gate's own decision function:
        # re-running it for this pair (report-only; the base
        # manifests are gone after publishing) must withhold
        # nothing.  A missing entry, a non-passing verdict or a
        # scan failure all surface as an exclusion here.
        withheld = virustotal_gate.compute_exclusions(
            report, [pair]
        )
        if withheld or matched_failures or not matched:
            verdict = withheld[0].verdict if withheld else "unknown"
            raise RuntimeError(
                f"Published APK {name} on release {tag} does "
                f"not re-prove a passing VirusTotal verdict for "
                f"{pair[0]} ({pair[1]}) (recomputed: {verdict}). "
                "Refusing to resume; investigate manually "
                "(PDCA P-10)."
            )
    return excluded_apk_names


def resume_published_release(tag: str, repository: str) -> None:
    """Finish a run whose release already published (C4-07/C3-10).

    ``publish_draft`` is the last destructive step of finalization;
    if the job failed after it (summary step, runner loss), the old
    code refused every re-run with "already exists and is published",
    so the persist job — gated on this job's success — could never
    execute for that run, and the published release's state never
    advanced.  Recovery required a brand-new full workflow run.

    A re-run now verifies that the published release is exactly what
    finalization would have produced, to the SAME integrity standard
    as the publish gate (audit B-05/M-2): the SHA256SUMS /
    exclusions / base-report integrity assets are attached (the VT
    cache and Markdown are required only when finalization
    produced them, exactly as on the publish side -- PDCA P-10),
    the VirusTotal decision is re-derived for the published APK
    set against the release's own exclusions and report, the
    SHA256SUMS file downloaded from the release lists exactly the
    attached APK set, and every listed APK's stored digest (REST)
    equals the digest SHA256SUMS claims for it.  It then removes any
    transfer debris uploaded after publishing, re-assembles the
    persist snapshot (recovering the exclusions file from the
    published release when the fresh workspace has none), re-reports
    the VT exclusions from the recovered file (R7-B-02), and returns
    success so the persist job can proceed for the SAME run.
    A published release that fails these checks is not a finalized
    release: it fails loudly, naming what is wrong, and is never
    overwritten.
    """
    names = set(draft_release.list_asset_names(tag, repository))
    debris = sorted(
        name for name in names if name.startswith(draft_release.TRANSFER_PREFIX)
    )
    if debris:
        draft_release.delete_assets(tag, repository, debris)
        for name in debris:
            print(f"Removed post-publish transfer asset from {tag}: {name}")
            names.discard(name)
    # PDCA P-10: exactly the assets finalization always attaches.
    # The VT cache (only when the export produced entries) and
    # the Markdown rendering (only when it exists) are optional
    # on the publish side, so they are optional here too; when
    # present they are still content-checked below.
    required = {
        SHA256SUMS.name,
        EXCLUSIONS_PATH.name,
        VT_REPORT.name,
    }
    missing = sorted(required - names)
    if missing:
        raise RuntimeError(
            f"Release {tag} is published but incomplete: integrity "
            f"asset(s) {', '.join(missing)} are missing, so it cannot "
            "be a finalized release. Refusing to overwrite it; "
            "investigate manually."
        )
    apk_names = {name for name in names if name.endswith(".apk")}
    if not apk_names:
        raise RuntimeError(
            f"Release {tag} is published but carries no APK assets; "
            "refusing to treat it as a finalized release."
        )
    # Publish-gate strength (HQ-H-34): the publish gate refuses
    # unexpected assets, so resume must too — an asset nobody
    # accounted for does not get a free pass just because the
    # release is already public.
    extras = sorted(names - apk_names - KNOWN_EXTRA_ASSETS)
    if extras:
        raise RuntimeError(
            f"Release {tag} carries unexpected asset(s) "
            f"{', '.join(extras)} that finalization would not have "
            "published. Refusing to resume; investigate manually "
            "(HQ-H-34)."
        )
    payloads = _verify_resume_integrity_contents(
        tag, repository, names
    )
    # PDCA P-10: re-derive the VirusTotal decision for the
    # published set BEFORE any SHA256SUMS repair, so repair can
    # never make a wrongly published set look consistent.
    excluded_apk_names = _verify_resume_vt_decision(
        tag, apk_names, payloads
    )
    # HQ-M-38: repair a wrong SHA256SUMS from the stored digests
    # before verifying, so a re-run can actually fix it.
    _repair_published_sha256sums(
        tag, repository, apk_names,
        excluded_apk_names=excluded_apk_names,
    )
    _verify_published_apk_digests(tag, repository, apk_names)
    _resume_snapshot_persist_inputs(tag, repository)
    # R7-B-02: a run killed after publish but before reporting never
    # filed the VT-exclusion issues, and this path used to return
    # without reporting them.  The recovered exclusions file lives
    # in the persist snapshot, not the working directory, so make it
    # visible to _report_exclusions() first.
    snapshot_exclusions = PERSIST_INPUTS_DIR / EXCLUSIONS_PATH.name
    if snapshot_exclusions.is_file() and not _exclusions_name_tag(
        EXCLUSIONS_PATH, tag
    ):
        shutil.copy2(snapshot_exclusions, EXCLUSIONS_PATH)
    # B-7: a reporting failure on resume surfaces (the caller has
    # already verified publication and records published=true
    # before re-raising), it is not a warning.  B-5: the published
    # release carries the exclusions asset (verified above), so
    # the file must exist locally and name this tag.
    _report_exclusions(expected_tag=tag)
    print(
        f"Release {tag} was already published and passed integrity "
        "verification; resuming so state persistence can run for "
        "this run."
    )
    print(f"Release URL: https://github.com/{repository}/releases/tag/{tag}")


def _reconcile_draft(
    tag: str,
    repository: str,
    apks: list[Path],
    *,
    verify_only: bool = False,
    allowed_extras: set[str] | None = None,
) -> list[Path]:
    """Make the draft match the approved set; exclude, never refuse.

    Fundamental rule (2026-12-11): pre-publish verification used to
    refuse the whole release for one leaked/extra/mismatched asset.
    Now the draft is reconciled instead: unapproved APKs, transfer
    leftovers and unknown extras are deleted (they must not ship),
    kept APKs are synced, and a kept APK whose upload or stored
    digest cannot be proven is excluded from this release (named
    loudly) while the proven rest publishes.  Returns the
    surviving APK paths; SHA256SUMS is regenerated if the set shrank.

    Fail-closed boundary (emergency HQ 2026-12-11 #2): excluding a
    leg is only safe when the draft's actual contents are proven.
    A listing failure, a digest-listing failure, or a deletion
    failure (of ANY unapproved asset, not just APKs — a leftover
    ci-transfer-* bundle is unpublished payload too) therefore
    blocks publishing instead of degrading to an assumed-empty or
    assumed-clean draft.  A sync-failed APK is excluded AND its
    existing draft asset is deleted; if that deletion fails,
    publishing blocks, because the excluded bytes would ship.

    C-1 (audit ledger 2026-12-11 #7): the whole reconcile runs on
    ONE asset listing (names + digests from list_asset_records).
    The old shape re-listed per APK inside sync_kept_apks([path])
    and again for the digest proof, twice over (two reconciles) —
    ~180 listings at full scale, a root cause of publish-time
    rate-limit exhaustion.  Now: one listing, sync_kept_apks once
    for all APKs reusing it, and the second reconcile
    (``verify_only=True``) is a single-list set/digest verification
    with no uploads: anything that appeared since the first pass is
    deleted, and a kept APK that is missing or digest-mismatched
    in that listing is excluded (its asset deleted), never
    re-uploaded on stale evidence.  The one deliberate extra
    listing is the post-upload digest proof, taken only when an
    upload actually happened (the pre-upload listing cannot prove
    bytes that were not there yet).
    """
    keep_stored = {
        draft_release.github_asset_name(path.name) for path in apks
    }
    try:
        records = dict(draft_release.list_asset_records(tag, repository))
    except Exception as error:  # noqa: BLE001 - unproven draft = no publish
        raise RuntimeError(
            f"Draft asset listing failed ({error}); the draft's "
            "contents cannot be proven, so nothing may publish "
            "from it."
        ) from error
    names = set(records)
    # Re-audit B-4: when the caller fixed the allowed extra set,
    # known extras outside it are stale (inspections/final-report/
    # cache assets this release did not produce) and are deleted
    # here like any other unapproved asset, instead of surviving
    # reconcile and shipping unverified.  Without a fixed set the
    # historical known-extra exemption stands.
    exempt = (
        set(allowed_extras)
        if allowed_extras is not None
        else KNOWN_EXTRA_ASSETS
    )
    delete_names = sorted(
        name
        for name in names
        if name not in keep_stored and name not in exempt
    )
    if delete_names:
        print(
            "::warning::Deleting unapproved asset(s) from draft so "
            "they do not ship: " + ", ".join(delete_names)
        )
        try:
            draft_release.delete_assets(tag, repository, delete_names)
        except Exception as error:  # noqa: BLE001 - leftover = no publish
            raise RuntimeError(
                "Unapproved asset(s) could not be removed from "
                f"the draft: {', '.join(delete_names)} ({error}); "
                "refusing to publish a draft still carrying them."
            ) from error
        for name in delete_names:
            records.pop(name, None)
    surviving: list[Path] = list(apks)
    if not verify_only:
        failures: list[tuple[Path, Exception]] = []
        _kept, uploaded = sync_kept_apks(
            tag, repository, apks, records=records, failures=failures
        )
        failed_paths = {path for path, _error in failures}
        for path, error in failures:
            print(f"::warning::APK {path.name} could not be synced "
                  f"to the draft ({error}); excluding it from "
                  "this release.")
            # Excluding the leg is not enough: an earlier upload of
            # this APK may already sit on the draft and would ship
            # unverified.  Remove it; failure blocks publishing.
            stored = draft_release.github_asset_name(path.name)
            if stored in records:
                try:
                    draft_release.delete_assets(
                        tag, repository, [stored]
                    )
                except Exception as delete_error:  # noqa: BLE001
                    raise RuntimeError(
                        f"Sync-failed APK {stored} could not be "
                        "removed from the draft; refusing to ship "
                        "unverified bytes."
                    ) from delete_error
                records.pop(stored, None)
        surviving = [path for path in apks if path not in failed_paths]
        if uploaded:
            # Digest proof for the bytes just uploaded needs a
            # fresh listing; when nothing uploaded, the listing
            # above already proves every kept digest (sync kept
            # each asset only on a proven match).
            try:
                records = dict(
                    draft_release.list_asset_records(tag, repository)
                )
            except Exception as error:  # noqa: BLE001 - unproven = no publish
                raise RuntimeError(
                    f"Digest listing failed ({error}); the synced APK "
                    "bytes cannot be proven, so nothing may publish."
                ) from error
    proven: list[Path] = []
    for path in surviving:
        stored = draft_release.github_asset_name(path.name)
        local = "sha256:" + hashlib.sha256(
            path.read_bytes()
        ).hexdigest()
        if records.get(stored) == local:
            proven.append(path)
        else:
            print(f"::warning::APK {path.name} stored digest "
                  "does not match local bytes; excluding it "
                  "from this release.")
            if stored in records:
                try:
                    draft_release.delete_assets(
                        tag, repository, [stored]
                    )
                except Exception as error:  # noqa: BLE001
                    raise RuntimeError(
                        f"Digest-mismatched APK {stored} could not "
                        "be removed from the draft; refusing to "
                        "ship unverified bytes."
                    ) from error
                records.pop(stored, None)
    surviving = proven
    if len(surviving) != len(apks):
        write_sha256sums(surviving, SHA256SUMS)
        _upload_best_effort(tag, repository, SHA256SUMS)
    return surviving


def _inspections_match_tag(tag: str) -> bool:
    if not VT_INSPECTIONS.is_file():
        return False
    try:
        payload = json.loads(VT_INSPECTIONS.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    return isinstance(payload, dict) and payload.get("release_tag") == tag


_ARCH_SEGMENTS = ("arm64-v8a", "armeabi-v7a", "x86_64", "x86", "universal")


def _pair_for_apk_name(name: str) -> tuple[str, str] | None:
    """(app, source) for a deliverable APK name, via build reports.

    Falls back to parsing ``{app}-{arch}-{source}-v{version}.apk``
    around the known arch segment.  None when neither proves it.
    """
    if REPORT_ROOT.is_dir():
        for path in sorted(REPORT_ROOT.rglob("*.json")):
            try:
                report = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if not isinstance(report, dict):
                continue
            outputs = report.get("output_apks") or []
            if name in outputs:
                app = str(report.get("app_name") or "")
                source = str(report.get("source") or "")
                if app and source:
                    return app, source
    stem = name.removesuffix(".apk")
    for arch in _ARCH_SEGMENTS:
        marker = f"-{arch}-"
        if marker in stem:
            app, rest = stem.split(marker, 1)
            source = rest.rsplit("-v", 1)[0] if "-v" in rest else rest
            if app and source:
                return app, source
    return None


def _record_reconcile_exclusions(
    tag: str,
    repository: str,
    dropped: list[Path],
    allowed_extras: set[str],
    integrity_files: dict[str, Path],
) -> None:
    """Producer side of the reconcile-exclusions hand-off (P-26).

    Legs dropped by draft reconciliation used to stay in the
    published notes' Included table with no asset behind them,
    because notes are generated before reconciliation.  Record
    them in ``reconcile_exclusions.json`` (uploaded as an integrity
    asset for notes/details rebuilds), regenerate the notes
    against it, and merge the pairs into the persist excluded set
    so their state never advances.
    """
    records = []
    pairs: set[tuple[str, str]] = set()
    for path in dropped:
        pair = _pair_for_apk_name(path.name)
        if pair is None:
            print(
                f"::warning::Reconcile dropped {path.name} but its "
                "(app, source) pair could not be proven; it is "
                "named in the notes appendix only."
            )
            records.append(
                {"app_name": path.name, "source": "unknown",
                 "reason": "excluded by draft reconciliation"}
            )
            continue
        pairs.add(pair)
        records.append(
            {"app_name": pair[0], "source": pair[1],
             "reason": "excluded by draft reconciliation"}
        )
    RECONCILE_EXCLUSIONS_PATH.write_text(
        json.dumps(
            {"release_tag": tag, "exclusions": records},
            ensure_ascii=False, indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    _upload_best_effort(tag, repository, RECONCILE_EXCLUSIONS_PATH)
    allowed_extras.add(RECONCILE_EXCLUSIONS_PATH.name)
    integrity_files[RECONCILE_EXCLUSIONS_PATH.name] = (
        RECONCILE_EXCLUSIONS_PATH
    )
    # Regenerate notes against the exclusion record; on any
    # failure keep the existing notes and append the dropped set
    # explicitly instead of publishing a wrong Included table.
    try:
        os.environ["RELEASE_TAG"] = tag
        from scripts.release_notes import render

        RELEASE_NOTES.write_text(render(VT_REPORT), encoding="utf-8")
        print(
            "Release notes regenerated without reconcile-excluded "
            f"leg(s): {sorted(pairs)}"
        )
    except Exception as error:  # noqa: BLE001 - appendix fallback
        print(
            f"::warning::Notes regeneration after reconcile failed "
            f"({error}); appending the excluded set instead."
        )
        with RELEASE_NOTES.open("a", encoding="utf-8") as notes:
            notes.write(
                "\n## Not included (draft reconciliation)\n\n"
                + "\n".join(
                    f"- {r['app_name']} ({r['source']})"
                    for r in records
                )
                + "\n"
            )
    # Persist must not advance dropped legs (PDCA P-02).
    for target in (
        EXCLUDED_PAIRS_PATH,
        PERSIST_INPUTS_DIR / EXCLUDED_PAIRS_PATH.name,
    ):
        existing: list[dict] = []
        if target.is_file():
            try:
                loaded = json.loads(target.read_text(encoding="utf-8"))
                if isinstance(loaded, list):
                    existing = [
                        item for item in loaded
                        if isinstance(item, dict)
                    ]
            except (OSError, ValueError):
                existing = []
        known = {
            (str(i.get("app_name") or ""), str(i.get("source") or ""))
            for i in existing
        }
        for app, source in sorted(pairs - known):
            existing.append({"app_name": app, "source": source})
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(
                json.dumps(existing, ensure_ascii=False, indent=2)
                + "\n",
                encoding="utf-8",
            )
        except OSError as error:
            print(
                f"::warning::Could not merge reconcile exclusions "
                f"into {target}: {error}"
            )


def _allowed_extra_assets(
    tag: str,
    *,
    cache_count: int,
) -> set[str]:
    """Non-APK assets this release legitimately carries (B-4).

    Exactly the integrity record create_release produces/uploads
    for THIS tag and run.  Anything else on the draft -- a stale
    inspections file, a legacy final-scan report, a cache that
    was not generated -- is deleted by reconcile and refused by
    the exact-set verify.
    """
    allowed = {
        SHA256SUMS.name,
        EXCLUSIONS_PATH.name,
        VT_REPORT.name,
    }
    if VT_REPORT_MD.is_file():
        allowed.add(VT_REPORT_MD.name)
    if _inspections_match_tag(tag):
        allowed.add(VT_INSPECTIONS.name)
    if cache_count and VT_CACHE.is_file() and VT_CACHE.stat().st_size:
        allowed.add(VT_CACHE.name)
    if SOURCE_TAGS_PATH.is_file():
        allowed.add(SOURCE_TAGS_PATH.name)
    return allowed


def _inspection_evidence_gaps(
    report_payload: dict | None,
    inspections_payload: dict | None,
    *,
    release_tag: str,
    shipping_pairs: set[tuple[str, str]] | None,
) -> list[tuple[str, str]]:
    """Tolerated detections that would ship without valid evidence.

    PDCA P-89: the decision itself lives in
    ``virustotal_gate.inspection_evidence_gaps`` (batch 5), and
    this wrapper calls it when present.  The local fallback is
    the identical rule, kept so this tree is correct before the
    two batch diffs are integrated; it must not drift from the
    gate helper:

    * scope: only tolerated entries belonging to a pair that
      will actually ship require evidence (``shipping_pairs``
      None keeps the strict all-entries scope);
    * content: a record counts as evidence only when it names
      this tag, affirms ``tolerated is True`` and carries an
      empty ``failed_checks`` list (gate base or absent).  Mere
      (file, sha256) presence -- including a record documenting
      a FAILED inspection -- is not evidence.
    """
    helper = getattr(
        virustotal_gate, "inspection_evidence_gaps", None
    )
    if helper is not None:
        return helper(
            report_payload,
            inspections_payload,
            release_tag=release_tag,
            shipping_pairs=shipping_pairs,
        )
    tolerated: set[tuple[str, str]] = set()
    provenance = (report_payload or {}).get("provenance")
    scan_started_at = (
        provenance.get("scan_started_at")
        if isinstance(provenance, dict)
        else None
    )
    results = (report_payload or {}).get("results")
    for item in results if isinstance(results, list) else []:
        if not isinstance(item, dict):
            continue
        if (
            virustotal_gate._effective_verdict(item, scan_started_at)
            != "clean-tolerated"
        ):
            continue
        filename = str(item.get("file") or "")
        if shipping_pairs is not None and not any(
            virustotal_gate.file_matches_pair(filename, app, source)
            for app, source in shipping_pairs
        ):
            continue
        tolerated.add((filename, str(item.get("sha256") or "")))
    if not tolerated:
        return []
    evidence: set[tuple[str, str]] = set()
    if (
        isinstance(inspections_payload, dict)
        and str(inspections_payload.get("release_tag") or "")
        == release_tag
        and isinstance(inspections_payload.get("inspections"), list)
    ):
        for item in inspections_payload["inspections"]:
            if not isinstance(item, dict):
                continue
            if item.get("tolerated") is not True:
                continue
            if item.get("failed_checks") != []:
                continue
            if item.get("gate") not in (None, "base"):
                continue
            evidence.add(
                (
                    str(item.get("file") or ""),
                    str(item.get("sha256") or ""),
                )
            )
    return sorted(tolerated - evidence)


def _require_inspection_evidence(
    tag: str,
    shipping_apk_names: set[str] | None = None,
) -> None:
    """Block publishing when a tolerated detection lacks evidence.

    Re-audit B-3: the inspections file used to join the integrity
    set only when it happened to exist and match the tag; when it
    was missing/corrupt/foreign, a release carrying tolerated
    single-engine PUP detections published with no inspection
    evidence at all.

    PDCA P-89: the requirement is scoped to the pairs that will
    actually ship (derived from the post-gate APK set), so a
    tolerated entry for a failed or already-withheld pair no
    longer stops the whole release, and a record counts only
    when it affirms tolerated with no failed checks for this
    tag.  A shipping APK whose pair cannot be parsed keeps the
    strict all-entries scope (fail closed).
    """
    shipping_pairs: set[tuple[str, str]] | None = None
    if shipping_apk_names is not None:
        shipping_pairs = set()
        for name in shipping_apk_names:
            pair = virustotal_gate.final_file_pair(name)
            if pair is None:
                shipping_pairs = None
                break
            shipping_pairs.add(pair)
    report_payload = virustotal_gate.load_report(VT_REPORT)
    inspections_payload = None
    if VT_INSPECTIONS.is_file():
        try:
            inspections_payload = json.loads(
                VT_INSPECTIONS.read_text(encoding="utf-8")
            )
        except (OSError, ValueError):
            inspections_payload = None
    missing = _inspection_evidence_gaps(
        report_payload,
        inspections_payload
        if isinstance(inspections_payload, dict)
        else None,
        release_tag=tag,
        shipping_pairs=shipping_pairs,
    )
    if missing:
        raise RuntimeError(
            "Tolerated VirusTotal detection(s) exist for "
            + ", ".join(name for name, _sha in missing)
            + f" but {VT_INSPECTIONS.name} does not carry "
            f"tag-matched ({tag}) detailed-inspection evidence "
            "affirming tolerated with no failed checks for "
            "them; refusing to publish a tolerated detection "
            "without its inspection record (B-3, PDCA P-89)."
        )


def _upload_best_effort(tag: str, repository: str, path: Path) -> bool:
    """Upload an integrity asset; the publish gate enforces it.

    The upload itself only warns on failure so the remaining
    preparation can finish and report every problem at once, but
    it is NOT optional: ``verify_ready_to_publish`` runs before
    publishing with these files in ``integrity_files`` and blocks
    the release when one is missing or digest-mismatched on the
    draft (emergency HQ 2026-12-11 #1).  The one exception is the
    VT cache, which joins the required set only when it was
    actually generated.
    """
    try:
        draft_release.upload_asset(tag, repository, path)
        return True
    except Exception as error:  # noqa: BLE001 - gate below enforces
        print(f"::warning::Could not attach {path.name} to {tag} "
              f"({error}); the pre-publish verification will "
              "refuse to publish without it.")
        return False


def _upload_best_effort_many(
    tag: str, repository: str, paths: list[Path]
) -> None:
    """Batch-upload integrity assets in ONE gh invocation.

    Same best-effort contract as _upload_best_effort (the publish
    gate enforces presence/digests); a batch failure falls back
    to per-file so one bad file does not lose the rest.
    """
    if not paths:
        return
    try:
        draft_release.upload_assets(
            tag, repository, [(path, None) for path in paths]
        )
    except Exception as error:  # noqa: BLE001 - gate enforces
        print(
            f"::warning::Batch integrity upload failed ({error}); "
            "retrying per file."
        )
        for path in paths:
            _upload_best_effort(tag, repository, path)


def _recover_plain_integrity_assets(
    tag: str, repository: str, remote_assets: set[str]
) -> None:
    """Recover integrity assets from the draft BEFORE the gate.

    PDCA P-09: the stripped-draft recovery used to run after
    ``enforce_release_gate``.  With no local VT report the gate
    withheld every pair and swept release-apks empty, so the
    recovery code below it was unreachable and a stripped draft
    could never publish.  Recovery therefore happens first.
    Only assets missing locally are fetched: a locally merged
    report (fresh chunks plus recovery) is newer evidence than
    the copy an earlier attempt uploaded, and must not be
    replaced by it.
    """
    for path in (VT_REPORT, VT_REPORT_MD, VT_INSPECTIONS):
        if not path.is_file() and path.name in remote_assets:
            draft_release.download_asset(
                tag, repository, path.name, path
            )
            print(f"Recovered {path.name} from the draft.")


def _materialize_stripped_draft_evidence(
    tag: str, repository: str, remote_assets: set[str]
) -> bool:
    """Rebuild the gate's evidence layout for a stripped draft.

    A stripped draft (finalization uploaded the integrity assets,
    deleted every transfer asset, then failed to publish) carries
    plain APKs plus SHA256SUMS / VT report / exclusions, but no
    build reports, no base-input manifests and no attributed
    artifact tree -- exactly the inputs the gate needs, so the
    gate withheld and swept everything (PDCA P-09).  The draft's
    own integrity record is sufficient to reconstruct that
    layout without weakening any check:

    * every local APK must be listed in the draft's SHA256SUMS
      with a matching digest (the set finalization approved);
    * no local APK may belong to a pair the draft's exclusions
      file withheld, or be named in it;
    * the recovered VT report's provenance must name this tag;
    * each pair's base-file entries from that report become its
      base-input manifests (file name + SHA-256), so the gate
      re-derives the same verdicts against the same expected
      files and hashes, and the APK is placed in the artifact
      tree under its pair so the matrix union evaluates it.

    A pair with no report entry gets no manifest and is withheld
    by the gate like any unscanned pair.  Anything inconsistent
    raises before the gate runs, leaving the draft untouched.
    Returns True when the draft was stripped and materialized.
    """
    if SHA256SUMS.name not in remote_assets:
        return False
    if any(
        name.startswith(draft_release.TRANSFER_PREFIX)
        for name in remote_assets
    ):
        return False
    local_apks = sorted(RELEASE_DIR.glob("*.apk"))
    if not local_apks:
        return False
    if REPORT_ROOT.is_dir() and any(REPORT_ROOT.glob("*.json")):
        # Build reports were collected, so the gate's evidence
        # layout exists and this is not the stripped shape --
        # whatever the draft's asset list looks like, the normal
        # gate path decides.  Materializing over collected
        # evidence would only replace it with weaker copies.
        return False
    import tempfile

    with tempfile.TemporaryDirectory(prefix="stripped-recovery-") as directory:
        root = Path(directory)
        sums_path = root / SHA256SUMS.name
        draft_release.download_asset(
            tag, repository, SHA256SUMS.name, sums_path
        )
        listed = parse_sha256sums(
            sums_path.read_text(encoding="utf-8"),
            origin=f"draft {tag}",
        )
        excluded_pairs: set[tuple[str, str]] = set()
        excluded_apk_names: set[str] = set()
        if EXCLUSIONS_PATH.name in remote_assets:
            exclusions_copy = root / EXCLUSIONS_PATH.name
            draft_release.download_asset(
                tag, repository, EXCLUSIONS_PATH.name, exclusions_copy
            )
            for item in virustotal_gate.load_exclusions(
                exclusions_copy, expected_tag=tag, strict=True
            ):
                app = str(item.get("app_name") or "")
                source = str(item.get("source") or "")
                if app and source:
                    excluded_pairs.add((app, source))
                for name in item.get("apk_files") or []:
                    if isinstance(name, str) and name:
                        excluded_apk_names.add(
                            draft_release.github_asset_name(name)
                        )
            # The draft's exclusions record replaces the checkout's
            # tracked copy; the gate rewrites it from its own
            # re-derived decision below either way.
            shutil.copy2(exclusions_copy, EXCLUSIONS_PATH)
    if not VT_REPORT.is_file():
        raise RuntimeError(
            f"Draft {tag} is stripped (SHA256SUMS present, transfer "
            "assets gone) but carries no VirusTotal report to "
            "recover, so no verdict can be proven for its APKs. "
            "Refusing to publish; rebuild in a normal run."
        )
    payload = virustotal_gate.load_report(VT_REPORT)
    provenance = (payload or {}).get("provenance")
    if (
        not isinstance(provenance, dict)
        or str(provenance.get("release_tag") or "") != tag
        or not str(provenance.get("run_id") or "")
        or not str(provenance.get("run_attempt") or "")
    ):
        raise RuntimeError(
            f"Recovered VirusTotal report for stripped draft {tag} "
            "has no complete provenance naming this tag, so its "
            "verdicts cannot be tied to this release. Refusing to "
            "publish; rebuild in a normal run."
        )
    results = [
        item for item in (payload or {}).get("results") or []
        if isinstance(item, dict)
    ]
    materialized_pairs: set[tuple[str, str]] = set()
    for apk in local_apks:
        stored = draft_release.github_asset_name(apk.name)
        digest = hashlib.sha256(apk.read_bytes()).hexdigest()
        if listed.get(stored) != digest:
            raise RuntimeError(
                f"APK {apk.name} collected from stripped draft "
                f"{tag} is not listed in its SHA256SUMS with a "
                "matching digest, so it is not part of the set "
                "finalization approved. Refusing to publish."
            )
        pair = virustotal_gate.final_file_pair(stored)
        if pair is None:
            raise RuntimeError(
                f"APK {apk.name} on stripped draft {tag} cannot "
                "be attributed to an (app, source) pair from its "
                "file name, so no VirusTotal verdict can cover "
                "it. Refusing to publish."
            )
        if pair in excluded_pairs or stored in excluded_apk_names:
            raise RuntimeError(
                f"APK {apk.name} on stripped draft {tag} belongs "
                f"to {pair[0]} ({pair[1]}), which the draft's "
                "exclusions file withheld. The stripped draft is "
                "inconsistent; refusing to publish."
            )
        artifact_dir = ARTIFACT_ROOT / f"apk-{pair[0]}-{pair[1]}"
        artifact_dir.mkdir(parents=True, exist_ok=True)
        target = artifact_dir / apk.name
        if not target.is_file():
            shutil.copy2(apk, target)
        if pair in materialized_pairs:
            continue
        materialized_pairs.add(pair)
        entries = [
            item for item in results
            if virustotal_gate.file_matches_pair(
                str(item.get("file") or ""), pair[0], pair[1]
            )
        ]
        for index, item in enumerate(entries):
            manifest_dir = (
                BASE_INPUTS_DIR
                / f"base-input-{pair[0]}-{pair[1]}"
                / f"entry-{index}"
            )
            manifest_dir.mkdir(parents=True, exist_ok=True)
            (manifest_dir / "manifest.json").write_text(
                json.dumps(
                    {
                        "app_name": pair[0],
                        "source": pair[1],
                        "path": str(item.get("file") or ""),
                        "sha256": str(item.get("sha256") or ""),
                    },
                    ensure_ascii=False,
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )
    print(
        f"Stripped draft {tag}: reconstructed gate evidence for "
        f"{len(materialized_pairs)} pair(s) from its integrity "
        "assets; the VirusTotal gate re-derives every verdict."
    )
    return True


def _ensure_expected_matrix(
    tag: str, repository: str, remote_assets: set[str]
) -> None:
    """Activate the gate's matrix union on resume/stripped paths.

    PDCA P-08: with EXPECTED_MATRIX unset the union is inactive
    and a pair whose build report is missing is never evaluated.
    Derive the expected set from the draft's own records and put
    it in the environment the gate reads; no derivable set is a
    refusal, not a warning.
    """
    if os.environ.get("EXPECTED_MATRIX", "").strip():
        return
    derived = draft_release.derive_expected_pairs(
        remote_assets, Path(".")
    )
    if not derived:
        raise RuntimeError(
            f"Cannot derive an expected (app, source) set for "
            f"draft {tag} from its records, so the VirusTotal "
            "gate's fail-closed matrix union cannot be activated. "
            "Refusing to publish; rebuild in a normal run."
        )
    os.environ["EXPECTED_MATRIX"] = json.dumps(
        [
            {"app_name": app, "source": source}
            for app, source in derived
        ]
    )
    print(
        "Derived the expected (app, source) set from the draft's "
        f"records ({len(derived)} pair(s)); the VirusTotal "
        "gate's fail-closed matrix union is active."
    )


def _write_published_output(
    published: bool, *, verified: bool | None = None
) -> None:
    output = os.getenv("GITHUB_OUTPUT")
    if output:
        with Path(output).open("a", encoding="utf-8") as handle:
            handle.write(f"published={'true' if published else 'false'}\n")
            if verified is not None:
                handle.write(
                    f"published_verified={'true' if verified else 'false'}\n"
                )


def create_release(tag: str, repository: str) -> None:
    title = f"Morphe AutoBuilds {tag}"
    print(f"Finalizing draft release: {tag}")

    info = draft_release.release_info(tag, repository)
    if info is None:
        raise RuntimeError(
            f"Draft release {tag} not found; the ensure-draft step must "
            "create it before build jobs upload their APKs."
        )
    if not info.get("isDraft"):
        try:
            resume_published_release(tag, repository)
        except ExclusionReportError:
            # B-7 + A-4: verification passed and the release is
            # published; only issue filing failed.  Record
            # published=true so persist still runs, then surface.
            _write_published_output(True, verified=True)
            raise
        # HQ4 #13: the resume path verified a published release, so
        # say so.  Without this the published output stayed empty and
        # downstream could not distinguish "resumed a published
        # release" from "died before publishing".
        _write_published_output(True, verified=True)
        return
    # The asset set for the withheld-APK deletion below comes from
    # the cross-checked listing, NOT from the release view captured
    # here: the view is capped (GraphQL first:100), so a deletion set
    # built from it silently skipped every withheld APK past the cap
    # (C4-11).  list_asset_names raises on an inconsistent listing,
    # so this is also the earliest full-scale sanity check.
    remote_assets = set(draft_release.list_asset_names(tag, repository))

    resume_draft = os.environ.get("MORPHE_RESUME_DRAFT") == "1"
    expected_target: str | None = None
    if resume_draft:
        # PDCA P-08: prove the draft is bound to a specific commit
        # before anything is gated, deleted or published, and
        # carry that SHA into publish_draft's re-read comparison.
        # Resume used to publish with targetCommitish verification
        # disabled entirely.
        expected_target = draft_release.bound_target_commitish(
            tag, repository
        )
    # PDCA P-09: recover the draft's integrity assets and, for a
    # stripped draft, reconstruct the gate's evidence layout
    # BEFORE the gate runs.  Recovery after the gate was
    # unreachable: the gate withheld every pair and swept
    # release-apks empty first.  Recovery is scoped to the
    # resume path: a normal run's workspace already holds the
    # collected evidence (and its draft still carries transfer
    # assets), so the locally merged report is the evidence
    # there and nothing is reconstructed over it.
    stripped_recovery = False
    if resume_draft:
        _recover_plain_integrity_assets(tag, repository, remote_assets)
        stripped_recovery = _materialize_stripped_draft_evidence(
            tag, repository, remote_assets
        )
    if resume_draft or stripped_recovery:
        _ensure_expected_matrix(tag, repository, remote_assets)

    # VirusTotal gate: withhold every app whose base APK did not come back
    # clean (or could not be conclusively scanned) before anything is
    # published.  Only the flagged apps are removed; the rest of the
    # release proceeds.  The decision is recorded in
    # virustotal_exclusions.json and in the release notes.  Patched
    # APKs are not re-inspected (owner decision 2026-12-11:
    # re-signing triggers generic repack detections).
    exclusions = virustotal_gate.enforce_release_gate(
        vt_report=VT_REPORT,
        artifact_root=ARTIFACT_ROOT,
        report_root=REPORT_ROOT,
        release_dir=RELEASE_DIR,
        exclusions_path=EXCLUSIONS_PATH,
        release_tag=tag,
        base_inputs_root=BASE_INPUTS_DIR,
    )
    if exclusions:
        print(
            f"VirusTotal gate withheld {len(exclusions)} app(s) from this release: "
            + ", ".join(
                f"{item.app_name} ({item.source})" for item in exclusions
            )
        )

    apks = sorted(RELEASE_DIR.glob("*.apk"))
    if not apks:
        # Every leg was withheld/excluded.  APKs were built, so a
        # silent success without publication is forbidden
        # (2026-12-11 targeted run: all five legs withheld by one
        # generic PUP detection, job green, nothing published).
        # File the exclusion issues, then fail loudly.
        _write_published_output(False)
        report_suffix = (
            _report_exclusions_on_failure_path(
                tag, len(exclusions)
            ) if exclusions else ""
        )
        # HQ4 #12: no clean skip here even with zero exclusions.  This
        # script only runs when the asset check already proved APKs
        # exist (skip_release=false) or on the resume route, so an
        # empty release-apks means the collect/gates lost them; the
        # clean "nothing built" skip belongs to the check step alone.
        raise RuntimeError(
            "No publishable APKs remain after the gates; "
            f"{len(exclusions)} leg(s) withheld and nothing "
            "published. Failing loudly instead of reporting "
            "success without a release." + report_suffix
        )
    if not VT_REPORT.is_file():
        # Run #9 failed here with a bare FileNotFoundError from
        # export_cache instead: the collect step had restored the APKs
        # but none of the vt-report transfer assets, so no consolidated
        # report existed.  Fail here, loudly and before anything is
        # deleted or published, naming the likely fault.
        print(
            "::error::VirusTotal report virustotal_base_results.json "
            f"is missing although {len(apks)} APK(s) were built; "
            "no verdict can be proven, so publication is skipped "
            "cleanly instead of shipping unscanned APKs."
        )
        _write_published_output(False)
        report_suffix = (
            _report_exclusions_on_failure_path(
                tag, len(exclusions)
            ) if exclusions else ""
        )
        raise RuntimeError(
            "VirusTotal report missing although APKs were built; "
            "nothing published. Failing loudly instead of "
            "reporting success without a release." + report_suffix
        )
    keep_names = {path.name for path in apks}
    # B-3 + PDCA P-89: a tolerated detection on a pair that will
    # actually ship, without tag-matched inspection evidence
    # affirming tolerated, blocks publishing here, before any
    # deletion/upload.
    _require_inspection_evidence(tag, keep_names)

    # Everything fallible and non-destructive happens BEFORE the first
    # deletion.  Destructive cleanup used to precede the fallible cache
    # upload and publish, so one transient failure stranded a stripped
    # draft that no re-run could recover (the transfer assets carrying
    # the build results were already gone).  Validating and preparing
    # all publish inputs first leaves the draft untouched on failure.
    if not RELEASE_NOTES.is_file() or RELEASE_NOTES.stat().st_size == 0:
        if resume_draft:
            # PDCA P-08: the resume job generates release notes
            # before this step; publishing a resumed draft with
            # fallback notes hid that the notes path never ran
            # (run 49468821823).  Missing notes on resume are a
            # refusal, and the draft stays unpublished and
            # resumable once notes generation is fixed.
            raise RuntimeError(
                "release_notes.md is missing or empty on a "
                "resume-from-draft publish; refusing to publish "
                "with fallback notes. Fix release-notes "
                "generation and dispatch the resume again."
            )
        # Notes generation is presentation, not a gate: publish
        # with minimal notes instead of losing the release.
        print("::warning::release_notes.md missing/empty; "
              "publishing with fallback notes.")
        RELEASE_NOTES.write_text(
            f"# {tag}\n\nRelease notes generation failed for this "
            "release; see the attached VirusTotal reports and "
            "SHA256SUMS.txt.\n",
            encoding="utf-8",
        )
    # Record the inspection scope in the published notes: base APKs
    # are VirusTotal-inspected, patched APKs are not re-inspected
    # (owner decision 2026-12-11).  Idempotent (HQ-L-26).
    existing_notes = RELEASE_NOTES.read_text(encoding="utf-8")
    if "patched APKs are not re-inspected" not in existing_notes:
        with RELEASE_NOTES.open("a", encoding="utf-8") as notes:
            notes.write(
                "\n> Note: VirusTotal inspection covers the base "
                "(unpatched) APKs; patched APKs are not re-inspected "
                "because re-signing triggers generic repack "
                "detections.\n"
            )
    try:
        count = export_cache(VT_REPORT, VT_CACHE)
    except Exception as error:  # noqa: BLE001 - cache is an extra
        print(f"::warning::VirusTotal cache export failed ({error}); "
              "publishing without the portable cache.")
        count = 0
    if not VT_CACHE.is_file() or VT_CACHE.stat().st_size == 0:
        print("::warning::VirusTotal portable cache export was "
              "empty; publishing without it.")
        count = 0
    write_sha256sums(apks, SHA256SUMS)
    # Free asset-cap headroom BEFORE uploading integrity assets:
    # at the 1000-asset cap, uploading first and stripping ~700
    # transfer assets afterwards blocked publication on a full
    # draft that stripping would have emptied.  Snapshot first
    # (persist inputs), then strip; both fail-soft.
    try:
        snapshot_persist_inputs()
    except Exception as error:  # noqa: BLE001 - persist is post-publish
        print(f"::warning::Persist snapshot failed ({error}); "
              "publishing anyway.")
    for strip, label in (
        (draft_release.remove_transfer_assets, "transfer"),
        (draft_release.remove_incomplete_assets, "incomplete"),
    ):
        try:
            removed = strip(tag, repository)
            if removed:
                print(f"Removed {len(removed)} {label} asset(s) "
                      "from the draft before integrity uploads")
        except Exception as error:  # noqa: BLE001 - reconcile retries
            print(f"::warning::Could not strip {label} assets "
                  f"({error}); final reconcile will retry.")

    # Uploads are idempotent (--clobber) and retried inside
    # draft_release, so they are safe to do before the destructive
    # phase and safe to repeat on a re-run.  All integrity assets
    # upload in ONE gh invocation (API reduction).
    integrity_uploads: list[Path] = []
    if count:
        integrity_uploads.append(VT_CACHE)
    integrity_uploads.append(SHA256SUMS)
    # A-3 (audit ledger 2026-12-11 #5): the consolidated base VT
    # report is a REQUIRED integrity asset below, but only the
    # workflow's continue-on-error step uploaded it -- when that
    # step failed, finalization blocked on an asset it never tried
    # to attach itself.  Upload it (and its Markdown rendering)
    # here, before verification, like every other integrity asset.
    integrity_uploads.append(VT_REPORT)
    if VT_REPORT_MD.is_file():
        integrity_uploads.append(VT_REPORT_MD)
    # B-4: detailed-inspection evidence for every tolerated
    # single-engine PUP detection ships as an integrity asset --
    # only when it was recorded for THIS tag (a stale file from
    # another run must not ship as this release's evidence).
    if _inspections_match_tag(tag):
        integrity_uploads.append(VT_INSPECTIONS)
    if not EXCLUSIONS_PATH.is_file():
        # The gate always writes this file (even with zero
        # exclusions); its absence means the gate's output was lost,
        # and publishing without it would silently break both the
        # rebuild and the persist leg's withheld set (RC-C R-A2).
        print(
            f"::warning::VirusTotal exclusions file {EXCLUSIONS_PATH} "
            "is missing although the gate ran; reconstructing it "
            "from the in-memory decision."
        )
        EXCLUSIONS_PATH.write_text(
            json.dumps(
                {"version": virustotal_gate.EXCLUSIONS_VERSION,
                 "release_tag": tag,
                 "exclusions": [
                    {"app_name": e.app_name, "source": e.source,
                     "verdict": e.verdict, "reason": e.reason}
                    for e in exclusions
                ]},
                ensure_ascii=False, indent=2,
            ) + "\n",
            encoding="utf-8",
        )
    # The rebuild-release-details job restores this from the
    # release to recompute the same gate decision; without it the
    # rebuilt notes listed withheld apps as shipped.
    integrity_uploads.append(EXCLUSIONS_PATH)
    if SOURCE_TAGS_PATH.is_file():
        # Resolved source tags for this run, so a later resume
        # renders notes/details against the tags actually built.
        integrity_uploads.append(SOURCE_TAGS_PATH)
    _upload_best_effort_many(tag, repository, integrity_uploads)
    if count:
        print(f"VirusTotal SHA cache attached to {tag} ({count} cached result(s))")
    print(f"SHA256SUMS attached to {tag} ({len(apks)} APK digest(s))")
    print("Consolidated base VirusTotal report attached to the draft")
    print("VirusTotal exclusions attached to the draft")

    # B-4: the exact non-APK set this release may carry; stale
    # known extras outside it are deleted by reconcile below.
    allowed_extras = _allowed_extra_assets(
        tag, cache_count=count
    )
    # Reconcile the draft to the approved set: unapproved assets
    # are deleted, kept APKs synced/proven per-file, unprovable
    # legs excluded — the proven rest publishes (2026-12-11).
    apks_before_reconcile = list(apks)
    apks = _reconcile_draft(
        tag, repository, apks, allowed_extras=allowed_extras
    )
    if not apks:
        _write_published_output(False)
        report_suffix = (
            _report_exclusions_on_failure_path(
                tag, len(exclusions)
            ) if exclusions else ""
        )
        raise RuntimeError(
            "No APK survived draft reconciliation although APKs were built; "
            "nothing published. Failing loudly instead of "
            "reporting success without a release." + report_suffix
        )
    keep_names = {path.name for path in apks}

    # The persist snapshot is assembled before the destructive
    # cleanup and publish (E-ARCH-5): from here on, any failure
    # leaves the snapshot on disk for the workflow to save.
    try:
        snapshot_persist_inputs()
    except Exception as error:  # noqa: BLE001
        print(f"::warning::Persist snapshot failed ({error}).")
    try:
        removed = draft_release.remove_transfer_assets(tag, repository)
    except Exception as error:  # noqa: BLE001 - reconcile deletes leftovers
        print(f"::warning::Transfer strip failed ({error}).")
        removed = []
    if removed:
        print(f"Removed {len(removed)} transfer asset(s) from the draft")
    # Starter records (uploads that never completed, e.g. a
    # rate-limited APK upload) hold no bytes and are excluded from
    # every listing; delete them here so the published release never
    # carries a broken asset.  The missing leg itself is reported by
    # the upload-incomplete issue path, never by failing the release.
    try:
        incomplete = draft_release.remove_incomplete_assets(tag, repository)
    except Exception as error:  # noqa: BLE001
        print(f"::warning::Starter strip failed ({error}).")
        incomplete = []
    if incomplete:
        print(
            f"Removed {len(incomplete)} incomplete (starter) "
            f"asset(s) from the draft: {', '.join(incomplete)}"
        )

    # Final pass: anything unapproved that appeared since the
    # reconcile (transfer debris, extras) is deleted, not refused.
    # This runs BEFORE the integrity set is fixed, because a set
    # that shrinks here regenerates SHA256SUMS.
    apks = _reconcile_draft(
        tag, repository, apks, verify_only=True,
        allowed_extras=allowed_extras,
    )
    if not apks:
        _write_published_output(False)
        report_suffix = (
            _report_exclusions_on_failure_path(
                tag, len(exclusions)
            ) if exclusions else ""
        )
        raise RuntimeError(
            "No APK survived final reconciliation although APKs were built; "
            "nothing published. Failing loudly instead of "
            "reporting success without a release." + report_suffix
        )
    keep_names = {path.name for path in apks}

    # The integrity record this release publishes (C4-12): every
    # file below was produced and uploaded above, and the
    # pre-publish verification REQUIRES each one on the draft with
    # a stored digest matching the local bytes — a failed upload
    # blocks publishing instead of shipping without it (emergency
    # HQ 2026-12-11 #1).  The VT cache is required only when it
    # was actually generated (count > 0); when it was not, a stale
    # cache asset from an earlier attempt must not ship either.
    integrity_files = {
        SHA256SUMS.name: SHA256SUMS,
        EXCLUSIONS_PATH.name: EXCLUSIONS_PATH,
        VT_REPORT.name: VT_REPORT,
    }
    if VT_REPORT_MD.is_file():
        integrity_files[VT_REPORT_MD.name] = VT_REPORT_MD
    if _inspections_match_tag(tag):
        # B-4: tolerated-PUP evidence is digest-verified like the
        # rest of the integrity record, not a loose attachment.
        integrity_files[VT_INSPECTIONS.name] = VT_INSPECTIONS
    if count and VT_CACHE.is_file() and VT_CACHE.stat().st_size:
        integrity_files[VT_CACHE.name] = VT_CACHE
    if SOURCE_TAGS_PATH.is_file():
        integrity_files[SOURCE_TAGS_PATH.name] = SOURCE_TAGS_PATH
    dropped = [
        path for path in apks_before_reconcile
        if path.name not in keep_names
    ]
    if dropped:
        _record_reconcile_exclusions(
            tag, repository, dropped, allowed_extras, integrity_files
        )
    # No stale-cache special case: reconcile already deleted a
    # cache asset this release did not generate (B-4), because it
    # is outside allowed_extras.

    # Final verification immediately before publishing (emergency
    # HQ 2026-12-11 #1/#2): still a draft, exact approved APK set,
    # no transfer/extras, every integrity asset present with a
    # matching stored digest.  This call is the gate — it must
    # stay wired here, and a test asserts that it is.
    verified_names = verify_ready_to_publish(
        tag, repository, keep_names, integrity_files,
        allowed_extras=allowed_extras,
    )
    expected_digests = {
        draft_release.github_asset_name(path.name):
            "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()
        for path in apks
    }
    expected_digests.update(
        {
            name: "sha256:"
            + hashlib.sha256(path.read_bytes()).hexdigest()
            for name, path in integrity_files.items()
        }
    )

    # publish_draft re-reads the release after publishing and
    # requires isDraft=false plus exactly the verified asset set
    # and digests before returning (#10); published=true below is
    # written only after that proof.
    try:
        draft_release.publish_draft(
            tag, repository, title=title, notes_file=RELEASE_NOTES,
            acknowledged=True,
            # Resume-from-draft: the draft is bound to the ORIGINAL
            # run's commit, not this run's GITHUB_SHA, so the
            # expected target is the bound SHA proven at the start
            # of finalization (bound_target_commitish) and
            # re-compared here at publish time (PDCA P-08).
            # Normal runs keep the GITHUB_SHA commit check.
            expected_target=expected_target,
            expected_asset_names=verified_names,
            expected_digests=expected_digests,
        )
    except draft_release.PublishedUnverifiedError:
        # A-4: public but unverified.  Record published=true (state
        # persistence gates on it and must not be stranded) with
        # published_verified=false, then fail loudly; a resume
        # re-run re-verifies the published release.
        _write_published_output(True, verified=False)
        print(
            "::error::Release published but UNVERIFIED; "
            "published=true/published_verified=false recorded. "
            "Re-run finalization to resume and re-verify."
        )
        raise
    _write_published_output(True, verified=True)
    print("Release published successfully!")
    print(f"Release URL: https://github.com/{repository}/releases/tag/{tag}")

    if exclusions:
        # B-7: filing failure fails the job (published=true is
        # already recorded above, so persist still runs).
        _report_exclusions(tag, len(exclusions))


def main() -> int:
    tag = os.getenv("RELEASE_TAG", "").strip()
    repository = os.getenv("GITHUB_REPOSITORY", "").strip()
    if not tag:
        raise RuntimeError("RELEASE_TAG is required")
    if not repository:
        raise RuntimeError("GITHUB_REPOSITORY is required")
    create_release(tag, repository)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
