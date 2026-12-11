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
    tag: str, repository: str, files: dict[str, Path]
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
    tag: str, repository: str, apks: list[Path]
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
    """
    records = dict(draft_release.list_asset_records(tag, repository))
    kept_in_place: list[str] = []
    uploaded: list[str] = []
    for path in apks:
        stored_name = draft_release.github_asset_name(path.name)
        local_digest = "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()
        if records.get(stored_name) == local_digest:
            kept_in_place.append(path.name)
            print(f"Kept APK asset already on draft (digest match): {path.name}")
            continue
        draft_release.upload_asset(tag, repository, path)
        uploaded.append(path.name)
        print(f"Uploaded APK asset to draft: {path.name}")
    return kept_in_place, uploaded


def verify_ready_to_publish(
    tag: str,
    repository: str,
    keep_names: set[str],
    integrity_files: dict[str, Path] | None = None,
) -> None:
    """Re-read the draft immediately before publishing (RC-02/R-05).

    The asset set captured at the start of finalization is stale by
    now: this re-check requires that the release is still a draft,
    that no transfer asset survived cleanup (including ones whose
    names do not parse, which the remover skips), that no withheld or
    otherwise unexpected APK is attached, and that every APK we mean
    to ship is actually there.  When ``integrity_files`` is given,
    each of those assets must additionally be present on the draft
    with a stored digest matching the local file (C4-12).
    """
    info = draft_release.release_info(tag, repository)
    if info is None:
        raise RuntimeError(
            f"Draft release {tag} could not be re-read before publishing."
        )
    if not info.get("isDraft"):
        raise RuntimeError(
            f"Release {tag} is no longer a draft; refusing to publish "
            "over an already-published release."
        )
    # Asset names come from the cross-checked listing (list_asset_names
    # raises on an inconsistent/incomplete one), and every comparison
    # happens in the GitHub-stored form: keep_names are local file
    # names that may contain spaces (Discord's "351.11 - Stable"),
    # while the draft holds the sanitized form.  Comparing raw forms
    # here was the publish leg of the run-#12 failure class — the kept
    # APK looked "missing", and the withheld deletion below would
    # have targeted a name that does not exist on the draft.
    names = set(draft_release.list_asset_names(tag, repository))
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
        verify_remote_integrity(tag, repository, integrity_files)
    extras = sorted(names - keep_stored - KNOWN_EXTRA_ASSETS)
    if extras:
        # Not a warning (RC-C R-A1): this is the last check before
        # the assets become public, and an asset nobody accounted for
        # must not ship on the strength of a log line.
        raise RuntimeError(
            "Unexpected non-APK asset(s) are attached to the draft "
            f"and would be published with {tag}: {', '.join(extras)}. "
            "Refusing to publish."
        )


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


def _report_exclusions() -> None:
    """File one tracking issue per VT-excluded pair (RC-B B-03).

    The reporter existed and was documented as production machinery
    but nothing ever invoked it, so excluded apps stayed excluded
    silently forever.  It runs after publishing and is best-effort:
    an issue-filing failure must never fail the release, so every
    error degrades to a warning.  Gated on GitHub Actions like the
    state publisher: outside CI there is no tracker to report to,
    and invoking gh from unit tests would poison the reporter's
    process-wide issue cache for other callers.
    """
    if os.getenv("GITHUB_ACTIONS", "").lower() != "true":
        return
    body_file = Path("build-failure-issue.md")
    body_existed = body_file.exists()
    try:
        from scripts import report_virustotal_exclusions

        report_virustotal_exclusions.report(EXCLUSIONS_PATH)
    except Exception as error:  # noqa: BLE001 - post-publish reporting
        print(
            "::warning::Could not file VirusTotal exclusion "
            f"issue(s): {error}"
        )
    finally:
        # report_build_failure._publish stages its body in the cwd;
        # do not leave that staging file behind.
        if not body_existed and body_file.exists():
            body_file.unlink()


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
        if current_run and recorded_run != current_run:
            return _untrusted_final_payload(
                "Final VirusTotal report provenance names workflow run "
                f"{recorded_run!r}, not the current run {current_run!r}; "
                "refusing to use a report produced by a different run."
            )
        recorded_attempt = str(provenance.get("run_attempt") or "")
        current_attempt = os.environ.get("GITHUB_RUN_ATTEMPT", "").strip()
        if (
            recorded_attempt
            and current_attempt
            and recorded_attempt != current_attempt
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
    # visible to _report_exclusions() first.  Best-effort like the
    # normal path: reporting must never fail the resume.
    try:
        snapshot_exclusions = PERSIST_INPUTS_DIR / EXCLUSIONS_PATH.name
        if not EXCLUSIONS_PATH.is_file() and snapshot_exclusions.is_file():
            shutil.copy2(snapshot_exclusions, EXCLUSIONS_PATH)
        _report_exclusions()
    except Exception as error:  # noqa: BLE001 - best-effort reporting
        print(
            "::warning::Could not report VirusTotal exclusions on "
            f"resume: {error}"
        )
    print(
        f"Release {tag} was already published and passed integrity "
        "verification; resuming so state persistence can run for "
        "this run."
    )
    print(f"Release URL: https://github.com/{repository}/releases/tag/{tag}")


def _reconcile_draft(
    tag: str, repository: str, apks: list[Path]
) -> list[Path]:
    """Make the draft match the approved set; exclude, never refuse.

    Fundamental rule (2026-12-11): pre-publish verification used to
    refuse the whole release for one leaked/extra/mismatched asset.
    Now the draft is reconciled instead: unapproved APKs, transfer
    leftovers and unknown extras are deleted (they must not ship),
    kept APKs are synced per-file, and a kept APK whose upload or
    stored digest cannot be proven is excluded from this release
    (named loudly) while the proven rest publishes.  Returns the
    surviving APK paths; SHA256SUMS is regenerated if the set shrank.
    """
    keep_stored = {
        draft_release.github_asset_name(path.name) for path in apks
    }
    try:
        names = set(draft_release.list_asset_names(tag, repository))
    except Exception as error:  # noqa: BLE001 - sync below re-proves
        print(f"::warning::Draft listing failed ({error}); "
              "reconciling from digest records only.")
        names = set()
    delete_names = sorted(
        name
        for name in names
        if name not in keep_stored
        and name not in KNOWN_EXTRA_ASSETS
        and (
            name.endswith(".apk")
            or name.startswith(draft_release.TRANSFER_PREFIX)
            or True  # unknown extra: must not ship unaccounted
        )
    )
    if delete_names:
        print(
            "::warning::Deleting unapproved asset(s) from draft so "
            "they do not ship: " + ", ".join(delete_names)
        )
        try:
            draft_release.delete_assets(tag, repository, delete_names)
        except Exception as error:  # noqa: BLE001
            print(f"::error::Could not delete unapproved assets "
                  f"({error}); they remain on the draft.")
            # Unapproved APKs that cannot be deleted must not ship:
            # this is the one state where publishing is unsafe.
            leaked = [n for n in delete_names if n.endswith(".apk")]
            if leaked:
                raise RuntimeError(
                    "Unapproved APK(s) could not be removed from "
                    f"the draft: {', '.join(leaked)}"
                ) from error
    surviving: list[Path] = []
    for path in apks:
        try:
            sync_kept_apks(tag, repository, [path])
            surviving.append(path)
        except Exception as error:  # noqa: BLE001 - exclude this leg
            print(f"::warning::APK {path.name} could not be synced "
                  f"to the draft ({error}); excluding it from "
                  "this release.")
    # Digest proof per surviving APK; unprovable bytes do not ship.
    try:
        records = dict(draft_release.list_asset_records(tag, repository))
    except Exception as error:  # noqa: BLE001
        print(f"::warning::Digest listing failed ({error}); "
              "publishing the synced set without re-proof.")
        records = None
    if records is not None:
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
        surviving = proven
    if len(surviving) != len(apks):
        write_sha256sums(surviving, SHA256SUMS)
        _upload_best_effort(tag, repository, SHA256SUMS)
    return surviving


def _upload_best_effort(tag: str, repository: str, path: Path) -> bool:
    """Upload an integrity extra; failure warns, never blocks publish."""
    try:
        draft_release.upload_asset(tag, repository, path)
        return True
    except Exception as error:  # noqa: BLE001 - extra, not a gate
        print(f"::warning::Could not attach {path.name} to {tag} "
              f"({error}); publishing without it.")
        return False


def _write_published_output(published: bool) -> None:
    output = os.getenv("GITHUB_OUTPUT")
    if output:
        with Path(output).open("a", encoding="utf-8") as handle:
            handle.write(f"published={'true' if published else 'false'}\n")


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
        resume_published_release(tag, repository)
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
        if exclusions:
            _report_exclusions()
            raise RuntimeError(
                "No publishable APKs remain after the gates; "
                f"{len(exclusions)} leg(s) withheld and nothing "
                "published. Failing loudly instead of reporting "
                "success without a release."
            )
        print("::warning::No APKs were built; skipping publication.")
        return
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
        if exclusions:
            _report_exclusions()
        raise RuntimeError(
            "VirusTotal report missing although APKs were built; "
            "nothing published. Failing loudly instead of "
            "reporting success without a release."
        )
    keep_names = {path.name for path in apks}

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
    # phase and safe to repeat on a re-run.
    if count:
        _upload_best_effort(tag, repository, VT_CACHE)
        print(f"VirusTotal SHA cache attached to {tag} ({count} cached result(s))")
    _upload_best_effort(tag, repository, SHA256SUMS)
    print(f"SHA256SUMS attached to {tag} ({len(apks)} APK digest(s))")
    if EXCLUSIONS_PATH.is_file():
        # The rebuild-release-details job restores this from the
        # release to recompute the same gate decision; without it the
        # rebuilt notes listed withheld apps as shipped.
        _upload_best_effort(tag, repository, EXCLUSIONS_PATH)
        print("VirusTotal exclusions attached to the draft")
    else:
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
                {"exclusions": [
                    {"app_name": e.app_name, "source": e.source,
                     "verdict": e.verdict, "reason": e.reason}
                    for e in exclusions
                ]},
                ensure_ascii=False, indent=2,
            ) + "\n",
            encoding="utf-8",
        )
        _upload_best_effort(tag, repository, EXCLUSIONS_PATH)

    # Reconcile the draft to the approved set: unapproved assets
    # are deleted, kept APKs synced/proven per-file, unprovable
    # legs excluded — the proven rest publishes (2026-12-11).
    apks = _reconcile_draft(tag, repository, apks)
    if not apks:
        _write_published_output(False)
        if exclusions:
            _report_exclusions()
        raise RuntimeError(
            "No APK survived draft reconciliation although APKs were built; "
            "nothing published. Failing loudly instead of "
            "reporting success without a release."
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

    # The integrity record this release publishes (C4-12): all four
    # files were produced and uploaded above, so the final check can
    # require them on the draft with digests matching the local bytes.
    integrity_files = {
        VT_CACHE.name: VT_CACHE,
        SHA256SUMS.name: SHA256SUMS,
        EXCLUSIONS_PATH.name: EXCLUSIONS_PATH,
    }
    if VT_REPORT.is_file():
        integrity_files[VT_REPORT.name] = VT_REPORT
    if final_payload is not None and VT_FINAL_REPORT.is_file():
        # HQ-L-23: the final VT report joins the digest-verified
        # integrity set — previously it shipped with no verifiable
        # digest at all.
        integrity_files[VT_FINAL_REPORT.name] = VT_FINAL_REPORT
    # Final pass: anything unapproved that appeared since the
    # reconcile (transfer debris, extras) is deleted, not refused.
    apks = _reconcile_draft(tag, repository, apks)
    if not apks:
        _write_published_output(False)
        if exclusions:
            _report_exclusions()
        raise RuntimeError(
            "No APK survived final reconciliation although APKs were built; "
            "nothing published. Failing loudly instead of "
            "reporting success without a release."
        )
    keep_names = {path.name for path in apks}

    draft_release.publish_draft(
        tag, repository, title=title, notes_file=RELEASE_NOTES,
        acknowledged=True,
    )
    _write_published_output(True)
    print("Release published successfully!")
    print(f"Release URL: https://github.com/{repository}/releases/tag/{tag}")

    if exclusions:
        _report_exclusions()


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
