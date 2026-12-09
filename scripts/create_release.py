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

A published release with this tag is never modified: if the tag's
release exists and is not a draft, this fails loudly (minute-granular
tags can collide between runs; silently overwriting a published release
destroyed one before).
"""

from __future__ import annotations

import hashlib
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


def run(command: list[str], *, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(command, check=check, text=True)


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
        lines.append(f"{digest}  {path.name}")
    output.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return output


def verify_ready_to_publish(
    tag: str, repository: str, keep_names: set[str]
) -> None:
    """Re-read the draft immediately before publishing (RC-02/R-05).

    The asset set captured at the start of finalization is stale by
    now: this re-check requires that the release is still a draft,
    that no transfer asset survived cleanup (including ones whose
    names do not parse, which the remover skips), that no withheld or
    otherwise unexpected APK is attached, and that every APK we mean
    to ship is actually there.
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
    leftover = sorted(
        name for name in names if name.startswith(draft_release.TRANSFER_PREFIX)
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


def _load_final_scan(tag: str, repository: str) -> dict[str, Any] | None:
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
    """
    names = draft_release.list_asset_names(tag, repository)
    if VT_FINAL_REPORT.name not in names:
        print(
            "Final VirusTotal scan did not run for this release; "
            "skipping the final-APK gate (the base-APK gate still applies).",
            flush=True,
        )
        return None
    draft_release.download_asset(
        tag, repository, VT_FINAL_REPORT.name, VT_FINAL_REPORT
    )
    return virustotal_gate.load_final_report(VT_FINAL_REPORT)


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
        raise RuntimeError(
            f"Release {tag} already exists and is published; refusing to "
            "overwrite it. Re-run the workflow so a fresh tag is generated."
        )
    remote_assets = {
        str(asset.get("name") or "") for asset in info.get("assets") or []
    }

    # The final scan's own record (AO2-01/AO2-X-02): whether the
    # final-APK scan ran is decided from the draft, and a corrupt
    # final report fails here — before the base gate prunes anything
    # and before any draft asset is deleted.
    final_payload = _load_final_scan(tag, repository)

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
        raise RuntimeError("No APK assets found in release-apks")
    if not VT_REPORT.is_file():
        # Run #9 failed here with a bare FileNotFoundError from
        # export_cache instead: the collect step had restored the APKs
        # but none of the vt-report transfer assets, so no consolidated
        # report existed.  Fail here, loudly and before anything is
        # deleted or published, naming the likely fault.
        raise RuntimeError(
            "VirusTotal report virustotal_base_results.json is missing "
            f"although {len(apks)} APK(s) were built. The collect step "
            "probably did not restore the vt-report transfer assets from "
            "the draft release (expected them under vt-chunks/). Refusing "
            "to publish APKs without a VirusTotal verdict."
        )
    keep_names = {path.name for path in apks}

    # Everything fallible and non-destructive happens BEFORE the first
    # deletion.  Destructive cleanup used to precede the fallible cache
    # upload and publish, so one transient failure stranded a stripped
    # draft that no re-run could recover (the transfer assets carrying
    # the build results were already gone).  Validating and preparing
    # all publish inputs first leaves the draft untouched on failure.
    if not RELEASE_NOTES.is_file() or RELEASE_NOTES.stat().st_size == 0:
        raise RuntimeError(
            "Release notes release_notes.md are missing or empty; "
            "refusing to finalize a release without them."
        )
    count = export_cache(VT_REPORT, VT_CACHE)
    if not VT_CACHE.is_file() or VT_CACHE.stat().st_size == 0:
        raise RuntimeError("VirusTotal portable cache export was empty")
    write_sha256sums(apks, SHA256SUMS)

    # Uploads are idempotent (--clobber) and retried inside
    # draft_release, so they are safe to do before the destructive
    # phase and safe to repeat on a re-run.
    draft_release.upload_asset(tag, repository, VT_CACHE)
    print(f"VirusTotal SHA cache attached to {tag} ({count} cached result(s))")
    draft_release.upload_asset(tag, repository, SHA256SUMS)
    print(f"SHA256SUMS attached to {tag} ({len(apks)} APK digest(s))")
    if EXCLUSIONS_PATH.is_file():
        # The rebuild-release-details job restores this from the
        # release to recompute the same gate decision; without it the
        # rebuilt notes listed withheld apps as shipped.
        draft_release.upload_asset(tag, repository, EXCLUSIONS_PATH)
        print("VirusTotal exclusions attached to the draft")
    else:
        # The gate always writes this file (even with zero
        # exclusions); its absence means the gate's output was lost,
        # and publishing without it would silently break both the
        # rebuild and the persist leg's withheld set (RC-C R-A2).
        raise RuntimeError(
            f"VirusTotal exclusions file {EXCLUSIONS_PATH} is missing "
            "although the release gate ran. Refusing to publish "
            "without the gate's recorded decision."
        )

    # Withheld apps: their APKs were uploaded to the draft by the build
    # jobs but pruned locally by the gate; delete them from the draft so
    # they never become public.  All comparisons are in the stored
    # (sanitized) form — remote_assets already are, and the local sets
    # are canonicalized — so a kept APK can never be deleted under its
    # raw name nor a withheld one missed (run-#12 publish leg).
    keep_stored = {draft_release.github_asset_name(name) for name in keep_names}
    collected_stored = {
        draft_release.github_asset_name(path.name)
        for path in ARTIFACT_ROOT.rglob("*.apk")
    } if ARTIFACT_ROOT.is_dir() else set()
    for name in sorted((collected_stored | remote_assets) - keep_stored):
        if (
            name.endswith(".apk")
            and name in remote_assets
            and not draft_release.is_transfer_asset(name)
        ):
            draft_release.delete_asset(tag, repository, name)
            print(f"Removed withheld APK asset from draft: {name}")

    # Re-upload every kept APK unconditionally (AO-SCR-08).
    # upload_asset uses --clobber, so this replaces any same-name asset
    # already on the draft with the LOCAL bytes.  SHA256SUMS above was
    # computed from those local bytes; if a stale same-name asset with
    # different bytes were left in place, the published digests would
    # not match the files users actually download.
    for path in apks:
        draft_release.upload_asset(tag, repository, path)
        print(f"Uploaded APK asset to draft: {path.name}")

    # The persist snapshot is assembled before the destructive
    # cleanup and publish (E-ARCH-5): from here on, any failure
    # leaves the snapshot on disk for the workflow to save.
    snapshot_persist_inputs()

    removed = draft_release.remove_transfer_assets(tag, repository)
    if removed:
        print(f"Removed {len(removed)} transfer asset(s) from the draft")

    verify_ready_to_publish(tag, repository, keep_names)

    draft_release.publish_draft(
        tag, repository, title=title, notes_file=RELEASE_NOTES
    )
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
