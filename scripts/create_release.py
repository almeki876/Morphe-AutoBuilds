"""Publish the run's draft release and attach its VirusTotal SHA cache.

The release itself is created as a DRAFT at the start of the run (see
scripts/draft_release.py) and build jobs upload their APKs to it
directly, because Actions artifact storage quota is exhausted by large
APK artifacts while release assets are not quota-limited.  This step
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
VT_FINAL_REPORT = Path("virustotal_final_results.json")
VT_FINAL_REPORT_MD = Path("virustotal_final_results.md")
VT_REPORT_MD = Path("virustotal_base_results.md")
VT_INSPECTIONS = Path("virustotal_inspections.json")
VT_CACHE = Path("virustotal-cache-v1.json")
ARTIFACT_ROOT = Path("all-apks")
REPORT_ROOT = Path("build-results")
EXCLUSIONS_PATH = Path("virustotal_exclusions.json")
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
    VT_FINAL_REPORT.name,
    VT_FINAL_REPORT_MD.name,
    EXCLUSIONS_PATH.name,
    VT_INSPECTIONS.name,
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


def _final_scan_enabled() -> bool | None:
    """The workflow's ``final_vt_scan`` input, as a tri-state.

    ``True``/``False`` when FINAL_VT_SCAN is set explicitly; ``None``
    when it is unset (older callers), in which case the historical
    asset-presence behaviour applies.
    """
    raw = os.environ.get("FINAL_VT_SCAN", "").strip().lower()
    if raw == "true":
        return True
    if raw == "false":
        return False
    if raw:
        # Audit m-5: an unrecognised value used to fall through to
        # the historical asset-presence behaviour — a fail-open for a
        # mistyped workflow input.  Fail loudly instead.
        raise RuntimeError(
            f"FINAL_VT_SCAN has an unrecognised value {raw!r}; "
            "expected 'true' or 'false'."
        )
    return None


def _untrusted_final_payload(reason: str) -> dict[str, Any]:
    """Final-gate payload that withholds every pair (unscanned)."""
    print(f"::error::{reason} Withholding every pair at the final gate.")
    return {"results": [], "failures": [reason]}


def _load_final_scan(
    tag: str,
    repository: str,
    *,
    scan_enabled: bool | None = None,
) -> dict[str, Any] | None:
    """Return the parsed final-scan report, or None when the scan was disabled.

    Presence is read from the draft itself via the cross-checked asset
    listing: the scan-final-apks job uploads
    ``virustotal_final_results.json`` onto the draft when it runs, and
    create-release only runs when that job succeeded or the scan was
    explicitly disabled — so the asset's presence on the draft is the
    scan's own record, not a flag that can drift from it.  The report
    is downloaded from the draft (the authoritative copy) and parsed
    strictly here, BEFORE the base gate prunes anything: a corrupt
    final report must fail before any deletion, local or remote.

    The scan must not be skippable silently (C5-05): when the
    workflow says the scan was enabled but the asset is missing, that
    is an error, not a skip; when the scan was disabled but a report
    is present, the report is stale evidence from another context and
    also an error.  A present report must carry provenance tying it
    to this release tag and this workflow run — release tags are
    minute-granular, so a leftover report from a different run with
    the same tag must not be trusted.
    """
    try:
        names = draft_release.list_asset_names(tag, repository)
    except Exception as error:  # noqa: BLE001 - withhold all, publish none
        print(f"::error::Final-scan report listing failed ({error}); "
              "withholding every pair at the final gate.")
        return {"results": [], "failures": [f"final scan report unavailable: {error}"]}
    if VT_FINAL_REPORT.name not in names:
        if scan_enabled:
            # Infra failure != detection (2026-12-11 fundamental
            # rule): a missing report withholds every pair at the
            # final gate (unscanned = excluded + issue) instead of
            # refusing the whole release at this layer.
            print(
                "::error::Final VirusTotal scan was enabled but "
                f"{VT_FINAL_REPORT.name} is not on draft {tag}; "
                "withholding every pair at the final gate."
            )
            return {"results": [], "failures": ["final scan report missing"]}
        print(
            "Final VirusTotal scan did not run for this release; "
            "skipping the final-APK gate (the base-APK gate still applies).",
            flush=True,
        )
        return None
    if scan_enabled is False:
        print(
            f"::warning::{VT_FINAL_REPORT.name} is present on draft "
            f"{tag} although the final scan was disabled; ignoring "
            "the stale report (base gate still applies)."
        )
        return None
    try:
        draft_release.download_asset(
            tag, repository, VT_FINAL_REPORT.name, VT_FINAL_REPORT
        )
        payload = virustotal_gate.load_final_report(VT_FINAL_REPORT)
    except Exception as error:  # noqa: BLE001 - corrupt = unscanned
        print(f"::error::Final VirusTotal report unusable ({error}); "
              "withholding every pair at the final gate.")
        return {"results": [], "failures": [f"final scan report unusable: {error}"]}
    provenance = payload.get("provenance")
    if scan_enabled:
        # Audit D4/B-06/m-5: when the scan was enabled, provenance is
        # REQUIRED — the old code checked fields only when a provenance
        # dict happened to be present and each value non-empty, so a
        # provenance-less report (a shape the producer itself can emit
        # when env vars are unset) was trusted unconditionally.
        if not isinstance(provenance, dict):
            return _untrusted_final_payload(
                "Final VirusTotal report carries no provenance; "
                "refusing to trust a report that cannot be tied to "
                "this release and run."
            )
        recorded_tag = str(provenance.get("release_tag") or "")
        if recorded_tag != tag:
            return _untrusted_final_payload(
                "Final VirusTotal report provenance names release tag "
                f"{recorded_tag!r}, not {tag!r}; refusing to use a "
                "report produced for a different release."
            )
        recorded_run = str(provenance.get("run_id") or "")
        current_run = os.environ.get("GITHUB_RUN_ID", "").strip()
        # Resume-from-draft (E-2): the operator explicitly dispatched
        # this tag; its reports were produced by the ORIGINAL run.
        # Provenance must still be complete and name this tag, but
        # the run/attempt are the original run's by construction.
        resume = os.environ.get("MORPHE_RESUME_DRAFT", "") == "1"
        if not recorded_run or (
            current_run and recorded_run != current_run and not resume
        ):
            return _untrusted_final_payload(
                "Final VirusTotal report provenance names workflow run "
                f"{recorded_run!r}, not the current run {current_run!r}; "
                "refusing to use a report produced by a different run."
            )
        # HQ2 #22: run_attempt is required, not optional — a report
        # from an earlier attempt of the same run (before a re-run
        # rebuilt the APKs) must not be accepted by omission.
        recorded_attempt = str(provenance.get("run_attempt") or "")
        current_attempt = os.environ.get("GITHUB_RUN_ATTEMPT", "").strip()
        if not recorded_attempt or (
            current_attempt and recorded_attempt != current_attempt
            and not resume
        ):
            return _untrusted_final_payload(
                "Final VirusTotal report provenance names run attempt "
                f"{recorded_attempt!r}, not the current attempt "
                f"{current_attempt!r}."
            )
    elif isinstance(provenance, dict):
        recorded_tag = str(provenance.get("release_tag") or "")
        if recorded_tag and recorded_tag != tag:
            return _untrusted_final_payload(
                "Final VirusTotal report provenance names release tag "
                f"{recorded_tag!r}, not {tag!r}; refusing to use a "
                "report produced for a different release."
            )
        recorded_run = str(provenance.get("run_id") or "")
        current_run = os.environ.get("GITHUB_RUN_ID", "").strip()
        if recorded_run and current_run and recorded_run != current_run:
            return _untrusted_final_payload(
                "Final VirusTotal report provenance names workflow run "
                f"{recorded_run!r}, not the current run {current_run!r}; "
                "refusing to use a report produced by a different run."
            )
        recorded_attempt = str(provenance.get("run_attempt") or "")
        current_attempt = os.environ.get("GITHUB_RUN_ATTEMPT", "").strip()
        if recorded_attempt and current_attempt and recorded_attempt != current_attempt:
            return _untrusted_final_payload(
                "Final VirusTotal report provenance names run attempt "
                f"{recorded_attempt!r}, not the current attempt "
                f"{current_attempt!r}."
            )
    return payload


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
    if not exclusions_copy.is_file():
        snapshot.mkdir(parents=True, exist_ok=True)
        try:
            draft_release.download_asset(
                tag, repository, EXCLUSIONS_PATH.name, exclusions_copy
            )
            print(
                "Recovered the exclusions file from the published "
                "release into the persist snapshot."
            )
        except Exception as error:  # noqa: BLE001 - reported, not fatal here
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
    tag: str, repository: str, apk_names: set[str]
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


def _verify_resume_integrity_contents(tag: str, repository: str) -> None:
    """Content-check the resume path's integrity assets (HQ-H-34).

    Presence alone is not verification: the exclusions file, the VT
    cache and the base report must PARSE as the JSON documents the
    persist/reporting steps will consume, and the final-scan report
    must be present — unless the published notes carry the
    explicit scan-disabled disclaimer, the only legitimate way a
    finalized release lacks one.
    """
    import tempfile

    json_assets = [EXCLUSIONS_PATH.name, VT_CACHE.name, VT_REPORT.name]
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
    names = set(draft_release.list_asset_names(tag, repository))
    if VT_FINAL_REPORT.name not in names:
        body = draft_release._draft_body(tag, repository)
        if "final (patched) APK VirusTotal scan was disabled" not in body:
            raise RuntimeError(
                f"Release {tag} is published but carries no final "
                f"VirusTotal report ({VT_FINAL_REPORT.name}) and its "
                "notes do not record the scan as disabled; it cannot "
                "be verified to publish-gate strength. Refusing to "
                "resume (HQ-H-34)."
            )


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
    as the publish gate (audit B-05/M-2): the SHA256SUMS / VT-cache /
    exclusions / base-report integrity assets are all attached, the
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
    required = {
        SHA256SUMS.name,
        VT_CACHE.name,
        EXCLUSIONS_PATH.name,
        VT_REPORT.name,
        "virustotal_base_results.md",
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
    _verify_resume_integrity_contents(tag, repository)
    # HQ-M-38: repair a wrong SHA256SUMS from the stored digests
    # before verifying, so a re-run can actually fix it.
    _repair_published_sha256sums(tag, repository, apk_names)
    _verify_published_apk_digests(tag, repository, apk_names)
    _resume_snapshot_persist_inputs(tag, repository)
    # R7-B-02: a run killed after publish but before reporting never
    # filed the VT-exclusion issues, and this path used to return
    # without reporting them.  The recovered exclusions file lives
    # in the persist snapshot, not the working directory, so make it
    # visible to _report_exclusions() first.
    snapshot_exclusions = PERSIST_INPUTS_DIR / EXCLUSIONS_PATH.name
    if not EXCLUSIONS_PATH.is_file() and snapshot_exclusions.is_file():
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


def _allowed_extra_assets(
    tag: str,
    *,
    final_payload: dict[str, Any] | None,
    cache_count: int,
) -> set[str]:
    """Non-APK assets this release legitimately carries (B-4).

    Exactly the integrity record create_release produces/uploads
    for THIS tag and run, plus the final-scan Markdown the scan
    job uploaded when the final scan ran.  Anything else on the
    draft -- a stale inspections file, a final report left by a
    scan-disabled context, a cache that was not generated -- is
    deleted by reconcile and refused by the exact-set verify.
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
    if final_payload is not None:
        allowed.add(VT_FINAL_REPORT.name)
        allowed.add(VT_FINAL_REPORT_MD.name)
    return allowed


def _require_inspection_evidence(
    tag: str,
    *,
    final_payload: dict[str, Any] | None,
) -> None:
    """Block publishing when a tolerated detection lacks evidence.

    Re-audit B-3: the inspections file used to join the integrity
    set only when it happened to exist and match the tag; when it
    was missing/corrupt/foreign, a release carrying tolerated
    single-engine PUP detections published with no inspection
    evidence at all.  Now: if any base- or final-report entry
    recomputes to clean-tolerated, the evidence file is REQUIRED,
    must name this tag, and must carry an entry for every such
    file+hash -- otherwise publishing is blocked.
    """
    tolerated: set[tuple[str, str]] = set()
    payloads: list[dict[str, Any] | None] = [
        virustotal_gate.load_report(VT_REPORT),
        final_payload,
    ]
    for payload in payloads:
        for item in (payload or {}).get("results") or []:
            if isinstance(item, dict) and (
                virustotal_gate._effective_verdict(item)
                == "clean-tolerated"
            ):
                tolerated.add(
                    (
                        str(item.get("file") or ""),
                        str(item.get("sha256") or ""),
                    )
                )
    if not tolerated:
        return
    evidence: set[tuple[str, str]] = set()
    if VT_INSPECTIONS.is_file():
        try:
            payload = json.loads(
                VT_INSPECTIONS.read_text(encoding="utf-8")
            )
        except (OSError, ValueError):
            payload = None
        if (
            isinstance(payload, dict)
            and payload.get("release_tag") == tag
            and isinstance(payload.get("inspections"), list)
        ):
            evidence = {
                (
                    str(item.get("file") or ""),
                    str(item.get("sha256") or ""),
                )
                for item in payload["inspections"]
                if isinstance(item, dict)
            }
    missing = sorted(tolerated - evidence)
    if missing:
        raise RuntimeError(
            "Tolerated VirusTotal detection(s) exist for "
            + ", ".join(name for name, _sha in missing)
            + f" but {VT_INSPECTIONS.name} does not carry "
            f"tag-matched ({tag}) detailed-inspection evidence "
            "for them; refusing to publish a tolerated detection "
            "without its inspection record (B-3)."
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

    # The final scan's own record (AO2-01/AO2-X-02): whether the
    # final-APK scan ran is decided from the draft, and a corrupt
    # final report fails here — before the base gate prunes anything
    # and before any draft asset is deleted.  An enabled scan with a
    # missing report is an error, not a skip (C5-05).
    scan_enabled = _final_scan_enabled()
    final_payload = _load_final_scan(
        tag, repository, scan_enabled=scan_enabled
    )

    # VirusTotal gate: withhold every app whose base APK did not come back
    # clean (or could not be conclusively scanned) before anything is
    # published.  Only the flagged apps are removed; the rest of the
    # release proceeds.  The decision is recorded in
    # virustotal_exclusions.json and in the release notes.
    exclusions = virustotal_gate.enforce_release_gate(
        vt_report=VT_REPORT,
        artifact_root=ARTIFACT_ROOT,
        report_root=REPORT_ROOT,
        release_dir=RELEASE_DIR,
        exclusions_path=EXCLUSIONS_PATH,
        release_tag=tag,
        base_inputs_root=BASE_INPUTS_DIR,
    )
    if final_payload is not None:
        # Final gate: withhold every app whose final (patched) APK did
        # not come back clean.  This runs BEFORE the release-apks
        # enumeration below, so withheld APKs are excluded from
        # keep_names and deleted from the draft by the existing
        # deletion loop.  Its decision merges into the same single
        # virustotal_exclusions.json as the base gate's.
        base_pairs = {(item.app_name, item.source) for item in exclusions}
        exclusions = virustotal_gate.enforce_final_gate(
            final_payload=final_payload,
            artifact_root=ARTIFACT_ROOT,
            report_root=REPORT_ROOT,
            release_dir=RELEASE_DIR,
            exclusions_path=EXCLUSIONS_PATH,
            release_tag=tag,
            existing_exclusions=exclusions,
            base_payload=virustotal_gate.load_report(VT_REPORT),
        )
        added = [
            item
            for item in exclusions
            if (item.app_name, item.source) not in base_pairs
        ]
        if added:
            print(
                "Final VirusTotal gate withheld "
                f"{len(added)} additional app(s) from this release: "
                + ", ".join(
                    f"{item.app_name} ({item.source})" for item in added
                )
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
    if not VT_REPORT.is_file() and VT_REPORT.name in remote_assets:
        # Stripped-draft recovery (HQ-H-33): an earlier finalization
        # attempt uploaded the consolidated base report as a plain
        # asset before the strip; recover it from the draft instead
        # of demanding the (deleted) transfer assets.
        draft_release.download_asset(tag, repository, VT_REPORT.name, VT_REPORT)
        print("Recovered the base VirusTotal report from the draft.")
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
    # B-3: a tolerated detection without tag-matched inspection
    # evidence blocks publishing here, before any deletion/upload.
    _require_inspection_evidence(tag, final_payload=final_payload)

    # Everything fallible and non-destructive happens BEFORE the first
    # deletion.  Destructive cleanup used to precede the fallible cache
    # upload and publish, so one transient failure stranded a stripped
    # draft that no re-run could recover (the transfer assets carrying
    # the build results were already gone).  Validating and preparing
    # all publish inputs first leaves the draft untouched on failure.
    if not RELEASE_NOTES.is_file() or RELEASE_NOTES.stat().st_size == 0:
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
    if final_payload is None and scan_enabled is False:
        # The final scan was explicitly disabled for this run: record
        # that in the published notes (C5-05) so the absence of a
        # final verdict is visible to readers instead of silent.
        # Idempotent (HQ-L-26): a second invocation in the same
        # workspace used to append the disclaimer twice.
        existing_notes = RELEASE_NOTES.read_text(encoding="utf-8")
        if "final (patched) APK VirusTotal scan was disabled" not in existing_notes:
            with RELEASE_NOTES.open("a", encoding="utf-8") as notes:
                notes.write(
                    "\n> Note: The final (patched) APK VirusTotal scan was "
                    "disabled for this release; only the base-APK "
                    "VirusTotal gate was applied.\n"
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
    _upload_best_effort_many(tag, repository, integrity_uploads)
    if count:
        print(f"VirusTotal SHA cache attached to {tag} ({count} cached result(s))")
    print(f"SHA256SUMS attached to {tag} ({len(apks)} APK digest(s))")
    print("Consolidated base VirusTotal report attached to the draft")
    print("VirusTotal exclusions attached to the draft")

    # B-4: the exact non-APK set this release may carry; stale
    # known extras outside it are deleted by reconcile below.
    allowed_extras = _allowed_extra_assets(
        tag, final_payload=final_payload, cache_count=count
    )
    # Reconcile the draft to the approved set: unapproved assets
    # are deleted, kept APKs synced/proven per-file, unprovable
    # legs excluded — the proven rest publishes (2026-12-11).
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
    # No stale-cache special case: reconcile already deleted a
    # cache asset this release did not generate (B-4), because it
    # is outside allowed_extras.
    if final_payload is not None:
        # HQ-L-23: the final VT report joins the digest-verified
        # integrity set — previously it shipped with no verifiable
        # digest at all.  The payload was parsed from this file,
        # so its absence now means the evidence was lost: block.
        if not VT_FINAL_REPORT.is_file():
            raise RuntimeError(
                f"Final VirusTotal report {VT_FINAL_REPORT} was "
                "loaded but is no longer on disk; refusing to "
                "publish without the final-scan evidence."
            )
        integrity_files[VT_FINAL_REPORT.name] = VT_FINAL_REPORT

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
            # run's commit, not this run's GITHUB_SHA; the operator
            # dispatched this exact tag, and every VT/integrity gate
            # above still ran.  Normal runs keep the commit check.
            expected_target=(
                "" if os.environ.get("MORPHE_RESUME_DRAFT") == "1" else None
            ),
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
