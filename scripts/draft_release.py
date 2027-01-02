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

Per-target aggregation (LEG-02 / item C): GitHub caps a release at
1,000 assets, and the old one-asset-per-file transfer needed 12
assets per target (90 targets projected 1,087), so the guard in
generate_release_tag.py refused full runs.  Small per-leg payloads
now travel in ONE tar bundle per producer step --
``ci-transfer-bundle--<app>--<source>--<bundle>.tar`` -- whose
internal manifest lists every entry's kind, file name, size and
SHA-256; collect verifies the manifest and digests and unpacks
behind the existing collect interface, so collect callers and the
directory layout they read are unchanged.  Only the two large /
final payloads stay unbundled: the base APK (one transfer asset,
so manifest-only and details collects never download it -- W2-41 /
E4-01) and the patched APK (the published release's own asset).
That was 6 assets per target; the download leg's three metadata
bundles are now ONE leg-meta bundle (API-call reduction,
2026-12-11: each bundle was a separate process paying draft
resolution + upload against the installation quota), leaving 4:
leg-meta bundle, base APK, build-status bundle, patched APK.
The legacy per-step bundles stay readable for resumed drafts.  Collect still restores legacy per-file transfer assets, so a
draft created before aggregation (or a mixed draft from a resumed
run) collects exactly as before.

Uploads stage a copy under the exact transfer name: `gh release upload
<tag> <file>#<name>` does NOT rename the asset (the `#...` part becomes
the asset's LABEL; the NAME stays the local file's basename).  Run #9
uploaded every transfer asset under its plain basename that way, so
collect silently skipped them all and the release failed at the
VirusTotal cache export.  Never reintroduce the `#` form here.

A published release is never touched: if a release with the tag already
exists and is not a draft, every operation here fails loudly instead of
overwriting it (the tag-collision lesson from create_release.py).

Draft resolution NEVER goes by tag alone: GitHub's by-tag lookups
(``gh release view``, ``releases/tags/<tag>``) answer 404 for drafts,
so existence/id/body resolution falls back to the releases LIST —
where drafts are visible — and fetches by numeric id.  Run
48503848673 lost its whole build stage to the by-tag assumption:
collect resolved nothing, restored nothing, and exited 0.
"""

from __future__ import annotations

import argparse
import fnmatch
import glob as glob_module
import hashlib
import inspect
import io
import json
import os
import random
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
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

# Ownership binding for the per-run transfer draft (C4-08/C3-15):
# ensure_draft stamps the creating run's id into the draft body, and
# a later run that generates the same minute-granular tag refuses to
# adopt a draft stamped with a different run id instead of silently
# inheriting the dead run's assets.  Since the stamp shipped, every
# workflow-created draft carries one; audit B-06 therefore refuses
# UNSTAMPED drafts too whenever a run owner is asserted (drafts made
# outside the workflow are not transfer hubs).
DRAFT_OWNER_MARKER = "Morphe-Run-Id:"

# Held-for-manual-publish marker (HQ-C-09 / LEG-03): a draft whose
# operator intends to publish it BY HAND after inspecting it carries
# this stamp in its body.  The 24h stale-draft sweep exempts marked
# drafts — without the exemption the housekeeping destroyed exactly
# the drafts the manual-publish gate was holding (the gate and the
# sweep contradicted each other).
AWAITING_PUBLISH_MARKER = "Morphe-Awaiting-Manual-Publish:"

# Download-side retry policy (HQ-H-31): collect restores ~700-1,000
# assets in the create-release job; a single transient error used to
# abort the whole 300-minute finalization because download_asset
# made exactly one attempt.
DOWNLOAD_ATTEMPTS = 4

# Draft creation retry policy (HQ-L-20): creation used to be a
# single point of failure — at most 3 attempts at a fixed 2 s
# interval, so a short API outage at run start aborted everything.
CREATE_ATTEMPTS = 5

# Payload kinds carried as transfer assets.
KIND_BUILD_STATUS = "build-status"
KIND_DOWNLOAD_STATUS = "download-status"
KIND_VT_REPORT = "vt-report"
KIND_BASE_INPUT = "base-input"
KIND_BASE_MANIFEST = "base-manifest"
KIND_APK_SOURCES = "apk-sources"
KIND_PROVIDER_OUTCOMES = "provider-outcomes"
KIND_VT_USAGE = "vt-usage"
KIND_SIGNER_OBSERVATIONS = "signer-observations"
KIND_BUNDLE = "bundle"

KNOWN_TRANSFER_KINDS = frozenset({
    KIND_BUILD_STATUS,
    KIND_DOWNLOAD_STATUS,
    KIND_VT_REPORT,
    KIND_BASE_INPUT,
    KIND_BASE_MANIFEST,
    KIND_APK_SOURCES,
    KIND_PROVIDER_OUTCOMES,
    KIND_VT_USAGE,
    KIND_SIGNER_OBSERVATIONS,
})

# Which collect group each payload kind restores into.  apk-sources
# is absent: it restores into the apks group as provenance metadata,
# not as a payload of its own (see collect_assets).
KIND_GROUPS = {
    KIND_BUILD_STATUS: "build-results",
    KIND_DOWNLOAD_STATUS: "download-results",
    KIND_VT_REPORT: "vt-chunks",
    KIND_BASE_INPUT: "base-inputs",
    KIND_BASE_MANIFEST: "base-manifests",
    KIND_PROVIDER_OUTCOMES: "provider-outcomes",
    KIND_VT_USAGE: "vt-usage",
    KIND_SIGNER_OBSERVATIONS: "signer-observations",
}

# Aggregated transfer bundles (LEG-02): one asset per producer step
# per target.  The registry is what lets collect decide, from the
# asset NAME alone, whether a bundle can contain anything the
# caller asked for -- a status-only collect must not download the
# base-meta bundle, and a manifest-only collect must not download
# anything large (W2-41).  The base APK and the patched APK are
# deliberately NOT bundled (see the module docstring).
BUNDLE_DOWNLOAD_META = "download-meta.tar"
BUNDLE_BASE_META = "base-meta.tar"
BUNDLE_VT_REPORT = "vt-report.tar"
BUNDLE_BUILD_STATUS = "build-status.tar"
BUNDLE_LEG_META = "leg-meta.tar"

TRANSFER_BUNDLES: dict[str, frozenset[str]] = {
    # Download leg, always(): the download status plus whatever
    # provider outcomes the leg recorded (provider outcomes are
    # optional; the status is not).
    BUNDLE_DOWNLOAD_META: frozenset(
        {KIND_DOWNLOAD_STATUS, KIND_PROVIDER_OUTCOMES}
    ),
    # Download leg, on success: base-input metadata (manifest.json,
    # origin.json) plus apk-sources provenance.  Collect derives
    # the base-manifests group from the manifest entry, so the old
    # duplicate base-manifest asset is gone.
    BUNDLE_BASE_META: frozenset({KIND_BASE_INPUT, KIND_APK_SOURCES}),
    # Download leg, after the base VT scan: report JSON + Markdown.
    BUNDLE_VT_REPORT: frozenset({KIND_VT_REPORT}),
    # Upload leg (fresh runner, pristine script): build status
    # text + report JSON.
    BUNDLE_BUILD_STATUS: frozenset({KIND_BUILD_STATUS}),
    # Download leg, once, after the VT finalize step: download
    # status + provider outcomes + base-input metadata +
    # apk-sources + VT report in ONE bundle, uploaded in the same
    # gh invocation as the unbundled base APK.  Replaces the three
    # separate download-meta / base-meta / vt-report uploads (each
    # a fresh process re-resolving the draft).  Base/VT entries are
    # present only when the download / VT scan succeeded; the
    # download status is always present.
    BUNDLE_LEG_META: frozenset({
        KIND_DOWNLOAD_STATUS,
        KIND_PROVIDER_OUTCOMES,
        KIND_BASE_INPUT,
        KIND_APK_SOURCES,
        KIND_VT_REPORT,
        KIND_VT_USAGE,
        KIND_SIGNER_OBSERVATIONS,
    }),
}

# Entries a bundle must carry to be well-formed, as
# (kind, filename-or-None-for-any).  Enforced on upload AND on
# collect: a download-meta bundle without a download status, or a
# base-meta bundle without manifest/apk-sources, is a producer bug
# and must fail loudly instead of restoring a partial leg.
BUNDLE_REQUIRED_ENTRIES: dict[str, frozenset[tuple[str, str | None]]] = {
    BUNDLE_DOWNLOAD_META: frozenset({(KIND_DOWNLOAD_STATUS, None)}),
    BUNDLE_BASE_META: frozenset({
        (KIND_BASE_INPUT, "manifest.json"),
        (KIND_APK_SOURCES, "apk-sources.json"),
    }),
    BUNDLE_VT_REPORT: frozenset({(KIND_VT_REPORT, None)}),
    BUNDLE_BUILD_STATUS: frozenset({(KIND_BUILD_STATUS, None)}),
    # Only the status is unconditional; _check_bundle_shape adds
    # the conditional requirements (base entries imply manifest +
    # apk-sources) so a partial base payload still fails loudly.
    BUNDLE_LEG_META: frozenset({(KIND_DOWNLOAD_STATUS, None)}),
}

BUNDLE_MANIFEST_NAME = "bundle-manifest.json"
# Bundles carry small metadata only, by design; anything larger is
# a producer bug (large payloads travel as plain transfer assets).
# The cap also bounds collect's in-memory unpack.
MAX_BUNDLE_BYTES = 64 * 1024 * 1024
# Base inputs can be split-APK archives, not only plain .apk files
# (src/downloader.py APK_ARCHIVE_SUFFIXES); they travel unbundled
# and collect must stream them to disk, never stage them in memory.
APK_ARCHIVE_SUFFIXES = (".apk", ".apkm", ".apks", ".xapk")
MAX_BUNDLE_ENTRIES = 256


# --- API-call accounting (2026-12-11 rate-limit reduction) -------
# Every gh invocation this module makes funnels through run() /
# run_readonly() (plus the binary asset download), so counting here
# counts the module's whole GitHub API surface.  With
# MORPHE_API_COUNT_FILE set, one JSON line {"site", "op", ...} is
# appended per invocation (retries included: each attempt is a real
# API spend).  "site" is the calling function in this module;
# "op" classifies the gh command.  Paginated calls carry
# "paginate": true plus an adjustment record with "calls" for the
# pages beyond the first (one page per 100 jq output lines), so
# summing "calls" (default 1) gives true API calls.  Uploads
# carry "files":
# gh POSTs once per file inside one invocation.  Counting must
# never fail the operation it measures.
_API_COUNT_LOCK = threading.Lock()


def _api_op(command: list[str]) -> str:
    args = [str(part) for part in command]
    if len(args) >= 3 and args[1] == "release":
        return f"release {args[2]}"
    if len(args) >= 3 and args[1] == "api":
        method = "GET"
        endpoint = ""
        skip_next = False
        for part in args[2:]:
            if skip_next:
                skip_next = False
                continue
            if part in ("-X", "--method"):
                skip_next = True
                continue
            if part.startswith("-"):
                if part in ("--jq", "--header", "-H", "-f", "-F", "--field", "--raw-field", "--input"):
                    skip_next = True
                continue
            endpoint = part
            break
        for index, part in enumerate(args):
            if part in ("-X", "--method") and index + 1 < len(args):
                method = args[index + 1].upper()
        # Template the endpoint: ids/tags collapse so aggregation
        # by op stays meaningful across legs.
        endpoint = re.sub(r"/\d+(?=/|$)", "/{id}", endpoint)
        endpoint = endpoint.split("?")[0]
        return f"api {method} {endpoint}" if endpoint else f"api {method}"
    if len(args) >= 3:
        return f"{args[1]} {args[2]}"
    return " ".join(args[1:]) or "gh"


def _count_api_call(command: list[str], extra_calls: int = 0) -> None:
    path = os.environ.get("MORPHE_API_COUNT_FILE", "").strip()
    if not path:
        return
    try:
        site = "unknown"
        for frame_info in inspect.stack()[1:]:
            name = frame_info.function
            if name in ("run", "run_readonly", "_count_api_call"):
                continue
            site = name
            break
        record: dict[str, object] = {"site": site, "op": _api_op(command)}
        job_label = os.environ.get("MORPHE_API_COUNT_JOB", "").strip()
        if job_label:
            record["job"] = job_label
        if extra_calls:
            # Adjustment record: only the extra pages (the base
            # record already counted the first page/invocation).
            record["calls"] = extra_calls
        if "--paginate" in command:
            record["paginate"] = True
        if record["op"] == "release upload":
            files = [
                part for part in command[3:]
                if not str(part).startswith("-")
            ]
            # command = gh release upload <tag> <file>... --repo <r>
            record["files"] = max(0, len(files) - 2)
        line = json.dumps(record, sort_keys=True) + "\n"
        with _API_COUNT_LOCK:
            with open(path, "a", encoding="utf-8") as handle:
                handle.write(line)
    except Exception:  # noqa: BLE001 - accounting never blocks work
        pass


def run(command: list[str], *, check: bool = True, timeout: float = 300) -> subprocess.CompletedProcess[str]:
    # Bounded (E7-L2): a stalled `gh` call must not burn the whole
    # 300-minute create-release job. 300s is far above any healthy
    # `gh` call (API round-trips and small asset transfers); callers
    # that move large assets can pass a larger timeout.
    _count_api_call(command)
    result = subprocess.run(
        command, check=check, text=True, capture_output=True, timeout=timeout
    )
    if "--paginate" in command and result.stdout:
        # gh fetched one page per 100 jq output lines; record the
        # pages beyond the first so aggregation counts true API
        # calls, not gh invocations.
        lines = sum(1 for line in result.stdout.splitlines() if line.strip())
        pages = (lines + 99) // 100
        if pages > 1:
            _count_api_call(command, extra_calls=pages - 1)
    return result


# Read-side rate-limit retry (2026-12-10 overnight, front split run
# 48554285434): the installation API quota ran dry mid-run and every
# Upload Build Output leg died at draft RESOLUTION (releases list /
# release_info) with HTTP 403 "API rate limit exceeded for
# installation" -- the upload itself already retried, but the reads
# before it did not, so Check Build Viability failed the same way,
# collect was skipped and no release was published.  The quota
# resets hourly, so read-only gh calls wait it out with long
# backoff + jitter (many matrix legs retry at once) instead of
# failing the leg.  Non-rate-limit failures return immediately.
READ_RATE_LIMIT_ATTEMPTS = 12  # budget-bounded; tail jobs raise the budget


def _is_rate_limit_detail(detail: str) -> bool:
    lowered = detail.lower()
    return "rate limit" in lowered or "secondary rate" in lowered


def _is_permanent_upload_detail(detail: str) -> bool:
    """Upload rejections no retry can clear (2026-12-11 archive cap).

    The job-log-archive-v1 draft reached GitHub's 1,000-asset cap;
    every leg's Archive Job Logs upload then got HTTP 422
    ``file_count`` limited and burned ~147 s retrying the permanent
    error 5 times with backoff, losing the evidence bundle anyway.
    A full release stays full until something prunes it, and an
    oversized file stays oversized, so these fail on the first
    attempt.  Rate-limit and 5xx details are transient and keep
    their retries; a bare 422 ``already_exists`` (a same-name race
    --clobber normally absorbs) is deliberately NOT permanent.
    """
    lowered = detail.lower()
    if _is_rate_limit_detail(lowered) or _is_transient_github_detail(lowered):
        return False
    if "file_count" in lowered or "file count" in lowered:
        return True
    if "too many assets" in lowered or "maximum number of assets" in lowered:
        return True
    return "http 413" in lowered or "file is too large" in lowered


def _is_transient_github_detail(detail: str) -> bool:
    """GitHub-side 5xx / garbled-response failures worth a short retry.

    Back split run 48571405526 (2026-12-10): four download legs had
    already fetched and identity-verified their APKs, then died at
    draft resolution because the releases read answered HTTP
    502/503/504 -- or an HTML error page that gh reported as
    ``invalid character 'o' in literal null``.  Those clear in
    seconds to minutes, unlike the hourly rate-limit quota, so they
    get a short backoff instead of failing the leg outright.
    """
    lowered = detail.lower()
    if re.search(r"http 50[0234]\b", lowered):
        return True
    return (
        "server error" in lowered
        or "service unavailable" in lowered
        or "couldn't respond to your request in time" in lowered
        or ("invalid character" in lowered and "literal" in lowered)
    )


def _rate_limit_sleep(attempt: int) -> None:
    """Wait out an installation rate limit (hourly quota reset)."""
    time.sleep(min(900.0, 60.0 * 2 ** (attempt - 1)) + random.uniform(0, 30))


# C-4 (audit ledger 2026-12-11 #9): when a tail job explicitly
# raises DRAFT_READ_BUDGET_SECONDS, that budget is SHARED by every
# read in the process (one deadline from the first read), not
# re-armed per call -- per-call re-arming let a collect of hundreds
# of reads each wait out a fresh hourly reset and outlive the step
# timeout.  Without the explicit env (matrix legs), each read keeps
# its own default budget, as before.
_SHARED_READ_DEADLINE: tuple[float, float] | None = None


def _read_deadline(budget: float) -> float:
    global _SHARED_READ_DEADLINE
    if "DRAFT_READ_BUDGET_SECONDS" not in os.environ:
        return time.monotonic() + budget
    if _SHARED_READ_DEADLINE is None or _SHARED_READ_DEADLINE[0] != budget:
        _SHARED_READ_DEADLINE = (budget, time.monotonic() + budget)
    return _SHARED_READ_DEADLINE[1]


def write_budget_seconds() -> float:
    """Total budget for write-side rate-limit waits (C-2).

    Reuses the tail job's read budget when no dedicated
    DRAFT_WRITE_BUDGET_SECONDS is set: the create-release job that
    can wait 3300s for reads can wait the same for publish/delete/
    upload instead of dying on the first hourly-quota 403.
    """
    raw = os.environ.get("DRAFT_WRITE_BUDGET_SECONDS") or os.environ.get(
        "DRAFT_READ_BUDGET_SECONDS", "600"
    )
    try:
        return max(0.0, float(raw))
    except ValueError:
        return 600.0


def _rate_limit_delay(attempt: int, detail: str = "") -> float:
    match = re.search(r"retry[-\s]?after[:\s]+(\d+)", detail.lower())
    if match:
        return min(900.0, max(5.0, float(match.group(1))))
    return min(900.0, 60.0 * 2 ** (attempt - 1)) + random.uniform(0, 30)


def wait_for_rate_quota(*, budget: float | None = None) -> None:
    """Wait out a known-exhausted core API quota before publishing.

    ``gh api rate_limit`` does not itself consume quota.  When the
    core quota is known to be exhausted, sleep until its reset
    (bounded by the write budget; a reset beyond the budget raises
    so the draft stays resumable instead of burning the job).  A
    failed quota CHECK does not block: the publish call's own
    rate-limit retry is the backstop, and refusing to publish
    because the advisory check failed would strand a ready draft.
    """
    if budget is None:
        budget = write_budget_seconds()
    try:
        result = run(["gh", "api", "rate_limit"], check=False, timeout=60)
        if result.returncode != 0:
            print("::warning::Rate-limit quota check failed; "
                  "proceeding (publish retries on rate limit).")
            return
        core = json.loads(result.stdout or "{}")["resources"]["core"]
        remaining = int(core["remaining"])
        reset = float(core["reset"])
    except Exception as error:  # noqa: BLE001 - advisory check
        print(f"::warning::Rate-limit quota check unusable ({error}); "
              "proceeding (publish retries on rate limit).")
        return
    if remaining > 0:
        return
    wait = reset - time.time() + 5
    if wait <= 0:
        return
    if wait > budget:
        raise RuntimeError(
            f"GitHub API core quota is exhausted and resets in "
            f"{wait:.0f}s, beyond the {budget:.0f}s write budget; "
            "leaving the draft unpublished and resumable instead of "
            "burning the job (C-2)."
        )
    print(f"GitHub API core quota exhausted; waiting {wait:.0f}s "
          "for the hourly reset before publishing (C-2).")
    time.sleep(wait)


class PublishedUnverifiedError(RuntimeError):
    """The release IS public but post-publish verification failed.

    Distinct from a publish failure (A-4): callers must record
    published=true (state persistence and resume depend on it) and
    surface the unverified state, never report the release as
    unpublished or lose the fact that it shipped.
    """


def run_readonly(command: list[str], *, timeout: float = 300) -> subprocess.CompletedProcess[str]:
    """Run a read-only gh call, waiting out rate limits and GitHub 5xx.

    Bounded by a total budget (DRAFT_READ_BUDGET_SECONDS, default
    600): nested retries used to stack to ~83 minutes per read,
    outliving the job timeout that was supposed to bound them and
    converting a rate limit into a cancelled tail job.  An
    explicitly raised budget is shared process-wide (C-4, see
    _read_deadline).
    """
    budget = float(os.environ.get("DRAFT_READ_BUDGET_SECONDS", "600"))
    deadline = _read_deadline(budget)
    if deadline - time.monotonic() <= 0:
        # Shared budget already spent by earlier reads: one plain
        # attempt, no waiting (the step timeout is the backstop).
        return run(command, check=False, timeout=timeout)
    result = run(command, check=False, timeout=min(timeout, max(1.0, deadline - time.monotonic())))
    attempt = 1
    while result.returncode != 0 and attempt < READ_RATE_LIMIT_ATTEMPTS:
        detail = (result.stderr or result.stdout or "")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        if _is_rate_limit_detail(detail):
            delay = min(900.0, 60.0 * 2 ** (attempt - 1)) + random.uniform(0, 30)
        elif _is_transient_github_detail(detail):
            delay = min(120.0, 10.0 * 2 ** (attempt - 1)) + random.uniform(0, 10)
        else:
            break
        if delay >= remaining:
            break
        time.sleep(delay)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        result = run(command, check=False, timeout=min(timeout, remaining))
        attempt += 1
    return result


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


def bundle_asset_name(app: str, source: str, bundle_filename: str) -> str:
    return transfer_asset_name(KIND_BUNDLE, app, source, bundle_filename)


def parse_bundle_asset_name(name: str) -> tuple[str, str, str] | None:
    """(app, source, bundle filename) for a bundle asset, else None."""
    parsed = parse_transfer_asset_name(name)
    if parsed is None or parsed[0] != KIND_BUNDLE:
        return None
    return parsed[1], parsed[2], parsed[3]


def _validate_bundle_entry(kind: str, filename: str) -> None:
    if kind not in KNOWN_TRANSFER_KINDS:
        raise RuntimeError(f"Unknown transfer kind in bundle entry: {kind!r}")
    if (
        not filename
        or filename in {".", ".."}
        or "/" in filename
        or "\\" in filename
        or filename.startswith("-")
    ):
        raise RuntimeError(f"Unsafe file name in bundle entry: {filename!r}")


def _check_bundle_shape(
    bundle_filename: str, entries: list[tuple[str, str]]
) -> None:
    """Registry/required-entry validation shared by upload and collect."""
    allowed = TRANSFER_BUNDLES.get(bundle_filename)
    if allowed is None:
        raise RuntimeError(
            f"Unknown transfer bundle {bundle_filename!r}; known bundles: "
            + ", ".join(sorted(TRANSFER_BUNDLES))
        )
    if not entries:
        raise RuntimeError(f"Transfer bundle {bundle_filename} is empty")
    if len(entries) > MAX_BUNDLE_ENTRIES:
        raise RuntimeError(
            f"Transfer bundle {bundle_filename} has {len(entries)} entries, "
            f"over the {MAX_BUNDLE_ENTRIES}-entry cap"
        )
    seen: set[tuple[str, str]] = set()
    for kind, filename in entries:
        _validate_bundle_entry(kind, filename)
        if kind not in allowed:
            raise RuntimeError(
                f"Transfer bundle {bundle_filename} may not carry kind "
                f"{kind!r} (allowed: {', '.join(sorted(allowed))})"
            )
        if (kind, filename) in seen:
            raise RuntimeError(
                f"Transfer bundle {bundle_filename} carries duplicate "
                f"entry {kind}/{filename}"
            )
        seen.add((kind, filename))
    if bundle_filename == BUNDLE_LEG_META and any(
        kind == KIND_BASE_INPUT for kind, _ in entries
    ):
        # A leg-meta carrying any base payload must carry the whole
        # base-meta set, exactly as the old base-meta bundle did.
        for required in (
            (KIND_BASE_INPUT, "manifest.json"),
            (KIND_APK_SOURCES, "apk-sources.json"),
        ):
            if required not in seen:
                raise RuntimeError(
                    f"Transfer bundle {bundle_filename} carries base "
                    f"entries but is missing its required "
                    f"{required[0]}/{required[1]} entry; refusing to "
                    "treat a partial leg as complete"
                )
    for required_kind, required_name in BUNDLE_REQUIRED_ENTRIES[bundle_filename]:
        if not any(
            kind == required_kind
            and (required_name is None or filename == required_name)
            for kind, filename in entries
        ):
            raise RuntimeError(
                f"Transfer bundle {bundle_filename} is missing its "
                f"required {required_kind} entry"
                + (f" ({required_name})" if required_name else "")
                + "; refusing to treat a partial leg as complete"
            )


def create_transfer_bundle(
    bundle_filename: str,
    entries: list[tuple[str, Path]],
    destination: Path,
) -> Path:
    """Write one aggregated transfer bundle (tar + digest manifest).

    ``entries`` is [(kind, local path)]; each payload is stored as
    ``payload/<kind>/<basename>`` and the manifest records its size
    and SHA-256 so collect can verify integrity before restoring
    anything.  Uncompressed tar: payloads are small metadata, and
    the large APKs never travel in bundles.
    """
    shaped = [(kind, path.name) for kind, path in entries]
    _check_bundle_shape(bundle_filename, shaped)
    payloads: list[tuple[str, str, bytes]] = []
    total = 0
    for kind, path in entries:
        if not path.is_file():
            raise RuntimeError(
                f"Transfer bundle {bundle_filename} entry {kind} file "
                f"does not exist: {path}"
            )
        data = path.read_bytes()
        total += len(data)
        if total > MAX_BUNDLE_BYTES:
            raise RuntimeError(
                f"Transfer bundle {bundle_filename} exceeds the "
                f"{MAX_BUNDLE_BYTES}-byte cap; large payloads travel "
                "as plain transfer assets, not in bundles"
            )
        payloads.append((kind, path.name, data))
    manifest = {
        "version": 1,
        "bundle": bundle_filename,
        "entries": [
            {
                "kind": kind,
                "filename": filename,
                "size": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
            }
            for kind, filename, data in payloads
        ],
    }
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(destination, "w") as archive:
        manifest_bytes = (
            json.dumps(manifest, indent=2, sort_keys=True) + "\n"
        ).encode("utf-8")
        info = tarfile.TarInfo(BUNDLE_MANIFEST_NAME)
        info.size = len(manifest_bytes)
        info.mtime = 0
        archive.addfile(info, io.BytesIO(manifest_bytes))
        for kind, filename, data in payloads:
            info = tarfile.TarInfo(f"payload/{kind}/{filename}")
            info.size = len(data)
            info.mtime = 0
            archive.addfile(info, io.BytesIO(data))
    return destination


def read_transfer_bundle(
    path: Path, bundle_filename: str
) -> list[tuple[str, str, bytes]]:
    """Read and verify a transfer bundle; [(kind, filename, bytes)].

    Fail-loud on every integrity problem: unreadable tar, missing /
    duplicate / malformed manifest, entries that do not match the
    manifest exactly (missing, extra, resized or digest-mismatched
    payloads), unsafe names, unknown kinds, or a bundle shape the
    registry does not allow.  A corrupt bundle must never restore a
    partial leg silently.
    """
    def fail(reason: str) -> RuntimeError:
        return RuntimeError(
            f"Transfer bundle {bundle_filename} ({path.name}) is "
            f"corrupt: {reason}"
        )

    if not path.is_file() or path.stat().st_size == 0:
        raise fail("no bytes arrived")
    if path.stat().st_size > MAX_BUNDLE_BYTES + 1024 * 1024:
        raise fail("larger than the bundle size cap")
    try:
        with tarfile.open(path, "r:*") as archive:
            members = archive.getmembers()
            names = [member.name for member in members]
            if len(names) != len(set(names)):
                raise fail("duplicate tar members")
            if names.count(BUNDLE_MANIFEST_NAME) != 1:
                raise fail("bundle manifest missing or duplicated")
            manifest_member = archive.getmember(BUNDLE_MANIFEST_NAME)
            if not manifest_member.isfile() or manifest_member.size > 1024 * 1024:
                raise fail("bundle manifest is not a small regular file")
            manifest_file = archive.extractfile(manifest_member)
            if manifest_file is None:
                raise fail("bundle manifest could not be read")
            try:
                manifest = json.loads(manifest_file.read().decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as error:
                raise fail(f"bundle manifest is not valid JSON: {error}")
            if not isinstance(manifest, dict) or manifest.get("version") != 1:
                raise fail("unsupported bundle manifest version")
            if manifest.get("bundle") != bundle_filename:
                raise fail(
                    f"manifest names bundle {manifest.get('bundle')!r}, "
                    f"not {bundle_filename!r}"
                )
            raw_entries = manifest.get("entries")
            if not isinstance(raw_entries, list) or not raw_entries:
                raise fail("bundle manifest lists no entries")
            entries: list[tuple[str, str, bytes]] = []
            expected_members = {BUNDLE_MANIFEST_NAME}
            total = 0
            for raw in raw_entries:
                if not isinstance(raw, dict):
                    raise fail("bundle manifest entry is not an object")
                kind = str(raw.get("kind") or "")
                filename = str(raw.get("filename") or "")
                try:
                    _validate_bundle_entry(kind, filename)
                except RuntimeError as error:
                    raise fail(str(error))
                member_name = f"payload/{kind}/{filename}"
                expected_members.add(member_name)
                if member_name not in names:
                    raise fail(f"payload {member_name} is missing")
                member = archive.getmember(member_name)
                if not member.isfile():
                    raise fail(f"payload {member_name} is not a regular file")
                extracted = archive.extractfile(member)
                if extracted is None:
                    raise fail(f"payload {member_name} could not be read")
                data = extracted.read()
                total += len(data)
                if total > MAX_BUNDLE_BYTES:
                    raise fail("payloads exceed the bundle size cap")
                if len(data) != raw.get("size"):
                    raise fail(
                        f"payload {member_name} size {len(data)} does not "
                        f"match the manifest ({raw.get('size')})"
                    )
                if hashlib.sha256(data).hexdigest() != raw.get("sha256"):
                    raise fail(
                        f"payload {member_name} SHA-256 does not match "
                        "the bundle manifest"
                    )
                entries.append((kind, filename, data))
            extra = sorted(set(names) - expected_members)
            if extra:
                raise fail(f"unlisted tar members: {', '.join(extra)}")
    except tarfile.TarError as error:
        raise fail(f"unreadable tar: {error}")
    try:
        _check_bundle_shape(
            bundle_filename, [(kind, filename) for kind, filename, _ in entries]
        )
    except RuntimeError as error:
        raise fail(str(error))
    return entries


def upload_transfer_bundle(
    tag: str,
    repository: str,
    app: str,
    source: str,
    bundle_filename: str,
    entries: list[tuple[str, Path]],
    extra_assets: list[tuple[str, Path]] | None = None,
    bundle_out: Path | None = None,
    plain_assets: list[Path] | None = None,
) -> str:
    """Bundle ``entries`` and upload them as ONE draft asset.

    The upload itself goes through upload_asset, so the draft-only
    rail (HQ-H-29), retries and the staged-rename rule all apply
    unchanged; the pristine upload leg runs this same code from its
    fresh-runner checkout, preserving the contents:read build /
    token-holding upload split.
    """
    if not app or not source or SEPARATOR in app or SEPARATOR in source:
        raise RuntimeError(
            f"Bundle upload needs a plain app/source pair, got "
            f"{app!r}/{source!r}"
        )
    asset_name = bundle_asset_name(app, source, bundle_filename)
    with tempfile.TemporaryDirectory(prefix="morphe-bundle-") as tmp:
        bundle_path = Path(tmp) / asset_name
        create_transfer_bundle(bundle_filename, entries, bundle_path)
        # Extra unbundled payloads (the base APK) ride the SAME gh
        # invocation: one draft resolution, one upload call.
        items: list[tuple[Path, str | None]] = [(bundle_path, asset_name)]
        for kind, path in extra_assets or []:
            items.append(
                (path, transfer_asset_name(kind, app, source, path.name))
            )
        # Plain-name payloads (the patched APK) ride the same
        # invocation under their final release name -- no transfer
        # prefix, so publish keeps them and collect attributes them
        # via the build-status bundle uploaded alongside.
        for path in plain_assets or []:
            if path.name.startswith(TRANSFER_PREFIX):
                raise RuntimeError(
                    "refusing to upload a plain asset whose name "
                    f"starts with {TRANSFER_PREFIX!r}: {path.name!r}"
                )
            items.append((path, path.name))
        upload_assets(tag, repository, items)
        if bundle_out is not None:
            # Exact copy of the uploaded bundle for the leg-meta
            # workflow artifact (same-run tail jobs restore from
            # the artifact instead of re-downloading the bundle
            # from the draft; the draft copy stays authoritative
            # for resume-from-draft).  Copied only AFTER the draft
            # upload succeeded, so the artifact never represents a
            # bundle that did not land on the draft.
            bundle_out.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(bundle_path, bundle_out)
    return asset_name


def _expand_entry_specs(
    entry_specs: list[str],
    glob_specs: list[str],
    optional_glob_specs: list[str],
    exclude_globs: list[str] | None = None,
) -> list[tuple[str, Path]]:
    """Expand CLI ``kind=path`` / ``kind=glob`` specs to bundle entries.

    A required glob matching nothing is an error (the producer step
    expected those files); an optional glob may match nothing (the
    provider-outcomes case).  Matches are sorted for determinism.
    """
    entries: list[tuple[str, Path]] = []

    def parse(spec: str) -> tuple[str, str]:
        kind, separator, rest = spec.partition("=")
        if not separator or not kind or not rest:
            raise RuntimeError(
                f"Bundle entry spec must be kind=path, got {spec!r}"
            )
        if kind not in KNOWN_TRANSFER_KINDS:
            raise RuntimeError(f"Unknown transfer kind in entry spec: {kind!r}")
        return kind, rest

    for spec in entry_specs:
        kind, raw_path = parse(spec)
        entries.append((kind, Path(raw_path)))
    for specs, required in ((glob_specs, True), (optional_glob_specs, False)):
        for spec in specs:
            kind, pattern = parse(spec)
            matches = sorted(
                Path(match)
                for match in glob_module.glob(pattern)
                if Path(match).is_file()
                and not any(
                    fnmatch.fnmatch(Path(match).name, excluded)
                    for excluded in (exclude_globs or [])
                )
            )
            if required and not matches:
                raise RuntimeError(
                    f"Bundle entry glob matched no files: {spec!r}"
                )
            entries.extend((kind, match) for match in matches)
    return entries



class ReleaseInfoError(RuntimeError):
    """A release lookup failed for a reason other than "not found"."""


# In-process tag -> numeric id cache.  Release ids are immutable, so
# caching the RESOLUTION is safe; isDraft/assets are still fetched
# fresh by id on every release_info call (the HQ-H-29 published-
# release upload guard depends on that freshness).  Without this,
# every release_info/upload_asset call in a leg re-ran the by-tag
# 404 probe plus a fully paginated releases list: ~28 API calls per
# upload leg, ~3,700 per split run, which exhausted the hourly
# installation quota mid-run; legs then slept in rate-limit retry
# until the 30-minute job timeout cancelled them (2026-12-11 front
# run 48649207823, three APK uploads lost).
_RELEASE_ID_CACHE: dict[tuple[str, str], str] = {}
# Releases this process has SEEN as drafts.  By-tag gh lookups
# (release view/download) 404 for drafts, so once a release is known
# to be a draft those probes are pure API waste: back run
# 48704819352 (2026-12-11) lost 8+ build legs when the installation
# quota ran dry at collect, and every leg was spending calls on a
# doomed by-tag download probe per asset plus a second paginated
# asset listing to resolve ids the first listing already carried.
_KNOWN_DRAFT_RELEASES: set[tuple[str, str]] = set()
_asset_id_cache: dict[tuple[str, str], dict[str, int]] = {}

# Per-process release_info / asset-table caches (API reduction):
# within one process (collect, finalization, a multi-file upload)
# the same release was re-read before nearly every operation.
# Entries live at most RELEASE_INFO_TTL_SECONDS and are dropped on
# every in-process mutation (upload/delete/publish/edit), so a
# cached view can only miss ANOTHER process's change inside the
# TTL window.  Callers whose decision must be current -- the
# publish gates, the publish re-read loop, ensure_draft -- pass
# fresh=True and bypass the cache.  upload_asset's draft guard
# (HQ-H-29) accepts a cached draft proof inside the TTL: publish
# only happens after every leg job finished, and the proof is
# dropped the moment this process publishes or deletes.
RELEASE_INFO_TTL_SECONDS = 60.0
_RELEASE_INFO_CACHE: dict[tuple[str, str], tuple[float, dict]] = {}
_ASSET_TABLE_CACHE: dict[tuple[str, str], tuple[float, list[dict]]] = {}
# When this process last proved the release is a draft.  Separate
# from the info cache: uploading changes the asset list (info
# cache dropped) but not the draft state, so back-to-back uploads
# in one process need no re-read at all.
_DRAFT_PROOF: dict[tuple[str, str], float] = {}


def _release_info_ttl() -> float:
    raw = os.environ.get("MORPHE_RELEASE_INFO_TTL_SECONDS", "")
    try:
        return max(0.0, float(raw)) if raw else RELEASE_INFO_TTL_SECONDS
    except ValueError:
        return RELEASE_INFO_TTL_SECONDS


def _asset_table_snapshot_path() -> Path | None:
    raw = os.environ.get("MORPHE_ASSET_TABLE_FILE", "").strip()
    return Path(raw) if raw else None


def _invalidate_release_cache(
    tag: str, repository: str, *, draft_proof: bool = False
) -> None:
    """Drop cached views after a mutation of this release."""
    _RELEASE_INFO_CACHE.pop((repository, tag), None)
    _ASSET_TABLE_CACHE.pop((tag, repository), None)
    snapshot = _asset_table_snapshot_path()
    if snapshot is not None:
        try:
            payload = json.loads(snapshot.read_text(encoding="utf-8"))
            if (
                payload.get("tag") == tag
                and payload.get("repository") == repository
            ):
                snapshot.unlink(missing_ok=True)
        except (OSError, ValueError):
            pass
    if draft_proof:
        _KNOWN_DRAFT_RELEASES.discard((repository, tag))
        _DRAFT_PROOF.pop((repository, tag), None)


def _cached_release_info(tag: str, repository: str) -> dict | None:
    entry = _RELEASE_INFO_CACHE.get((repository, tag))
    if entry is None:
        return None
    stamp, info = entry
    if time.monotonic() - stamp > _release_info_ttl():
        _RELEASE_INFO_CACHE.pop((repository, tag), None)
        return None
    return info


def _seeded_release_id(tag: str, repository: str) -> str | None:
    """Draft id handed over by the ensure-draft job (job outputs).

    The ensure job resolves/creates the draft once and exports its
    numeric id; downstream jobs pass it as
    MORPHE_DRAFT_RELEASE_ID (+ MORPHE_DRAFT_RELEASE_TAG as a guard
    against a stale value naming a different release).  With the id
    seeded, a leg process skips the by-tag 404 probe and the
    paginated releases list entirely -- that pair, paid by every
    leg process, was the largest remaining per-leg API cost
    (2026-12-11 reduction, item 1).  The id only seeds RESOLUTION:
    release_info still fetches the release by id and checks
    isDraft fresh, so the published-release upload guard
    (HQ-H-29) is unchanged.  A missing/mismatched seed falls back
    to the list resolution (resume runs, cache drafts, local use).
    """
    release_id = os.environ.get("MORPHE_DRAFT_RELEASE_ID", "").strip()
    if not release_id.isdigit():
        return None
    seeded_tag = os.environ.get("MORPHE_DRAFT_RELEASE_TAG", "").strip()
    if seeded_tag and seeded_tag != tag:
        return None
    seeded_repo = os.environ.get("MORPHE_DRAFT_REPOSITORY", "").strip()
    if seeded_repo and seeded_repo != repository:
        return None
    _RELEASE_ID_CACHE[(repository, tag)] = release_id
    # The ensure job proved this release is the run's draft; the
    # by-tag download probe can only 404 for it.  (By-id download
    # also works if it has since been published, and publish
    # invalidates this set in-process.)
    _KNOWN_DRAFT_RELEASES.add((repository, tag))
    return release_id


def _list_release_records(
    repository: str, wanted_tag: str | None = None
) -> list[dict]:
    """{id, tag_name, draft} for every release, via the releases LIST.

    By-tag lookups (``gh release view``, ``releases/tags/<tag>``)
    resolve only PUBLISHED releases: GitHub answers 404 for a draft
    even though the draft exists (run 48503848673: the transfer draft
    2026.12.10.1724 held 627 assets while every by-tag lookup 404'd,
    so collect restored nothing and all 90 build legs died at the
    staging gate).  Drafts ARE present in the releases list for an
    authenticated caller, so draft resolution goes through the list
    and matches by tag.  A list failure whose detail itself reports
    "not found" degrades to an empty list; any other failure raises
    ReleaseInfoError with the gh output.
    """
    # Manual pagination at per_page=100 with an early stop: the
    # list is newest-first and a run's draft is among the newest
    # releases, so resolving one tag normally costs ONE page
    # instead of walking every release the repository ever made
    # (gh --paginate fetched all pages unconditionally).  A full
    # listing (wanted_tag None) still walks every page.
    records: list[dict] = []
    page = 1
    while True:
        result = run_readonly(
            [
                "gh", "api",
                f"repos/{repository}/releases?per_page=100&page={page}",
                "--jq", ".[] | {id: .id, tag_name: .tag_name, draft: .draft}",
            ],
        )
        if result.returncode != 0:
            detail = (result.stderr or result.stdout or "").strip()
            if "not found" in detail.lower():
                return records
            raise ReleaseInfoError(
                f"Could not list releases in {repository}: {detail}"
            )
        page_records = 0
        for line in result.stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(item, dict) and item.get("id") is not None:
                records.append(item)
                page_records += 1
        if wanted_tag is not None and any(
            str(record.get("tag_name") or "") == wanted_tag
            for record in records
        ):
            return records
        if page_records < 100:
            return records
        page += 1


def find_release_record(tag: str, repository: str) -> dict | None:
    """The releases-list record for ``tag``, or None when absent.

    This is the ONLY reliable existence check for drafts (see
    ``_list_release_records``); a by-tag 404 proves nothing about a
    draft.
    """
    for record in _list_release_records(repository, wanted_tag=tag):
        if str(record.get("tag_name") or "") == tag:
            _RELEASE_ID_CACHE[(repository, tag)] = str(record["id"])
            if record.get("draft"):
                _KNOWN_DRAFT_RELEASES.add((repository, tag))
            return record
    return None


def release_info(
    tag: str, repository: str, *, fresh: bool = False
) -> dict | None:
    """Return the gh JSON view of a release, or None when it does not exist.

    Only a genuine "release not found" maps to None.  Any other gh
    failure (auth, rate limit, network) raises ReleaseInfoError
    (RC-A A1-F02): converting those to None made callers act on the
    false premise "the release does not exist" — collect restored
    nothing and exited 0, and failure reporting silently processed
    zero apps while the step stayed green.

    Draft fallback: ``gh release view`` resolves by tag and 404s for
    drafts, so a "not found" from the view is re-checked against the
    releases list; a draft found there is fetched by its numeric id
    and returned in the view's shape (plus the ``id``).
    """
    if not fresh:
        cached = _cached_release_info(tag, repository)
        if cached is not None:
            return cached
    cached_id = _RELEASE_ID_CACHE.get((repository, tag)) or _seeded_release_id(
        tag, repository
    )
    if cached_id is not None:
        # Resolution already done (this process, or seeded by the
        # ensure-draft job output): one fresh by-id
        # fetch instead of the by-tag 404 probe + paginated list.
        info = _release_info_by_id(tag, repository, cached_id)
        _RELEASE_INFO_CACHE[(repository, tag)] = (time.monotonic(), info)
        if info.get("isDraft"):
            _DRAFT_PROOF[(repository, tag)] = time.monotonic()
        return info
    result = run_readonly(
        [
            "gh", "release", "view", tag,
            "--repo", repository,
            "--json", "isDraft,tagName,assets,body",
        ],
    )
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip()
        if "not found" not in detail.lower():
            raise ReleaseInfoError(
                f"Could not read release {tag} in {repository}: {detail}"
            )
        record = find_release_record(tag, repository)
        if record is None:
            return None
        info = _release_info_by_id(tag, repository, str(record["id"]))
        _RELEASE_INFO_CACHE[(repository, tag)] = (time.monotonic(), info)
        if info.get("isDraft"):
            _DRAFT_PROOF[(repository, tag)] = time.monotonic()
        return info
    info = json.loads(result.stdout)
    if isinstance(info, dict) and info.get("isDraft"):
        _KNOWN_DRAFT_RELEASES.add((repository, tag))
    if isinstance(info, dict):
        _RELEASE_INFO_CACHE[(repository, tag)] = (time.monotonic(), info)
        if info.get("isDraft"):
            _DRAFT_PROOF[(repository, tag)] = time.monotonic()
    return info


def _release_info_by_id(tag: str, repository: str, release_id: str) -> dict:
    """Fresh release view fetched by numeric id (drafts included)."""
    by_id = run_readonly(
        ["gh", "api", f"repos/{repository}/releases/{release_id}"],
    )
    if by_id.returncode != 0:
        by_id_detail = (by_id.stderr or by_id.stdout or "").strip()
        raise ReleaseInfoError(
            f"Release {tag} in {repository} resolved to id "
            f"{release_id} but fetching it by id failed: {by_id_detail}"
        )
    payload = json.loads(by_id.stdout)
    payload_tag = str(payload.get("tag_name") or "")
    if payload_tag and payload_tag != tag:
        # A seeded/cached id naming a DIFFERENT release must never
        # be trusted for this tag (job-output hand-over guard).
        raise ReleaseInfoError(
            f"Release id {release_id} in {repository} is tag "
            f"{payload_tag}, not {tag}; refusing to use it"
        )
    if payload.get("draft"):
        _KNOWN_DRAFT_RELEASES.add((repository, tag))
    return {
        "isDraft": bool(payload.get("draft")),
        "tagName": str(payload.get("tag_name") or tag),
        "body": str(payload.get("body") or ""),
        "id": int(release_id) if release_id.isdigit() else release_id,
        "assets": [
            # Keep the view's asset fields consumers read (archive
            # pruning needs createdAt, footprint accounting size):
            # a name-only fallback would silently disable pruning
            # whenever this path served a draft.
            {
                "name": str(asset.get("name") or ""),
                "size": int(asset.get("size") or 0),
                "createdAt": str(asset.get("created_at") or ""),
                # Upload state ("uploaded" / "starter"): a starter
                # asset is an upload that never completed (2026-12-11
                # back run: rate-limited photoshop-mix upload left a
                # starter record); its bytes are not downloadable, so
                # asset listings must be able to tell it apart.
                "state": str(asset.get("state") or ""),
            }
            for asset in payload.get("assets") or []
            if isinstance(asset, dict)
        ],
    }


def _release_id(tag: str, repository: str) -> str:
    """The numeric REST id of a release, resolved from its tag.

    The by-tag endpoint 404s for drafts, so on failure the releases
    list is consulted (drafts are visible there); only when the tag
    is absent from the list too does resolution fail, and the error
    carries both lookups' output.
    """
    cached_id = _RELEASE_ID_CACHE.get((repository, tag)) or _seeded_release_id(
        tag, repository
    )
    if cached_id is not None:
        return cached_id
    id_result = run_readonly(
        [
            "gh", "api", f"repos/{repository}/releases/tags/{tag}",
            "--jq", ".id",
        ],
    )
    release_id = (id_result.stdout or "").strip()
    if id_result.returncode == 0 and release_id.isdigit():
        _RELEASE_ID_CACHE[(repository, tag)] = release_id
        return release_id
    tag_detail = (id_result.stderr or id_result.stdout or "").strip()
    record = find_release_record(tag, repository)
    if record is not None:
        return str(record["id"])
    raise ReleaseInfoError(
        f"Could not resolve the numeric id of release {tag} in "
        f"{repository}: by-tag lookup failed ({tag_detail}); the tag "
        "does not appear in the repository release list either"
    )


def _paginated_asset_table(
    tag: str, repository: str, *, fresh: bool = False
) -> list[dict]:
    """Every asset record via ONE paginated REST listing.

    Rows carry id/name/digest/state/size together: names, digests,
    sizes, incomplete (starter) records and the name->id map all
    derive from this single listing instead of each paying its own
    paginated walk (API reduction; list_asset_records alone used
    to walk it twice).  Cached per process for the release-info
    TTL and dropped on any in-process mutation; gate callers pass
    fresh=True.  Only completed uploads are collectable assets --
    a "starter" record is an upload that died mid-flight (rate
    limit, runner loss) whose bytes do not exist (2026-12-11 back
    run 48674028296); callers filter on state.
    """
    key = (tag, repository)
    if not fresh:
        entry = _ASSET_TABLE_CACHE.get(key)
        if entry is not None and time.monotonic() - entry[0] <= _release_info_ttl():
            return entry[1]
        # Shared listing across steps of one job: a previous
        # process in this workspace already paid the paginated
        # walk; reuse its snapshot inside the TTL instead of
        # re-walking per step (2026-12-11 reduction, item 3).
        # Mutations by any process in the job delete the snapshot
        # (_invalidate_release_cache); gate callers pass fresh=True
        # and never read it.
        snapshot = _asset_table_snapshot_path()
        if snapshot is not None:
            try:
                payload = json.loads(snapshot.read_text(encoding="utf-8"))
                ttl = float(
                    os.environ.get(
                        "MORPHE_ASSET_TABLE_SNAPSHOT_TTL_SECONDS", "300"
                    )
                )
                if (
                    payload.get("tag") == tag
                    and payload.get("repository") == repository
                    and time.time() - float(payload.get("stamp") or 0) <= ttl
                    and isinstance(payload.get("rows"), list)
                ):
                    rows = [
                        row for row in payload["rows"]
                        if isinstance(row, dict) and row.get("name")
                    ]
                    mapping = {
                        str(row["name"]): int(row["id"])
                        for row in rows
                        if row.get("id") is not None
                    }
                    if mapping:
                        _asset_id_cache[key] = mapping
                    _ASSET_TABLE_CACHE[key] = (time.monotonic(), rows)
                    return rows
            except (OSError, ValueError, TypeError):
                pass
    release_id = _release_id(tag, repository)
    result = run_readonly(
        [
            "gh", "api", "--paginate",
            f"repos/{repository}/releases/{release_id}/assets?per_page=100",
            "--jq",
            ".[] | [.id, .name, (.digest // \"\"), (.state // \"\"), "
            "(.size // 0), (.created_at // \"\")] | @tsv",
        ],
    )
    if result.returncode != 0:
        raise ReleaseInfoError(
            f"Could not list assets of release {tag} in {repository}: "
            f"{(result.stderr or '').strip()}"
        )
    rows: list[dict] = []
    mapping: dict[str, int] = {}
    for line in result.stdout.splitlines():
        if not line.strip():
            continue
        parts = line.split("\t")
        if len(parts) >= 5 and parts[0].strip().isdigit():
            row = {
                "id": int(parts[0].strip()),
                "name": parts[1].strip(),
                "digest": parts[2].strip(),
                "state": parts[3].strip(),
                "size": int(parts[4].strip() or 0)
                if parts[4].strip().isdigit() else 0,
                # Archive pruning ages assets by createdAt; rows from
                # an older snapshot may lack it (empty = unknown age,
                # never age-pruned, still cap-pruned oldest-first).
                "createdAt": parts[5].strip() if len(parts) >= 6 else "",
            }
        elif len(parts) == 2 and parts[0].strip().isdigit():
            # Tolerate an id/name-only listing (older gh / doubles).
            row = {"id": int(parts[0].strip()), "name": parts[1].strip(),
                   "digest": "", "state": "", "size": 0}
        elif len(parts) == 2:
            row = {"id": None, "name": parts[0].strip(),
                   "digest": parts[1].strip(), "state": "", "size": 0}
        else:
            row = {"id": None, "name": line.strip(),
                   "digest": "", "state": "", "size": 0}
        if not row["name"]:
            continue
        rows.append(row)
        if row["id"] is not None:
            mapping[row["name"]] = row["id"]
    if mapping:
        _asset_id_cache[key] = mapping
    _ASSET_TABLE_CACHE[key] = (time.monotonic(), rows)
    snapshot = _asset_table_snapshot_path()
    if snapshot is not None:
        try:
            snapshot.parent.mkdir(parents=True, exist_ok=True)
            snapshot.write_text(
                json.dumps(
                    {
                        "tag": tag,
                        "repository": repository,
                        "stamp": time.time(),
                        "rows": rows,
                    }
                ),
                encoding="utf-8",
            )
        except OSError:
            pass
    return rows


def list_release_asset_records(
    tag: str, repository: str, *, fresh: bool = False
) -> list[dict]:
    """Every asset record (name/size/createdAt/state), paginated.

    Efficiency audit 2027-01-02: job-log-archive sat at 801 assets
    over its 800 cap for 4 days because prune_archive read
    release_info(), whose embedded assets array is never paginated
    (see _paginated_asset_names), so the cap excess was invisible
    to the prune.  Cap/age pruning must use this listing.
    """
    return _paginated_asset_table(tag, repository, fresh=fresh)


def _uploaded_rows(rows: list[dict]) -> list[dict]:
    return [r for r in rows if r["state"] in ("", "uploaded")]


def _paginated_asset_names(tag: str, repository: str) -> list[str]:
    """Uploaded asset names, via the paginated REST endpoint.

    ``gh release view`` never paginates its embedded assets array,
    so its listing is an unverified completeness premise for
    drafts holding several hundred assets (RC-A A1-F01); this
    listing is the cross-check.
    """
    return [r["name"] for r in _uploaded_rows(_paginated_asset_table(tag, repository))]


def list_incomplete_asset_names(tag: str, repository: str) -> list[str]:
    """Names of assets whose upload never completed (state != uploaded).

    These records hold no downloadable bytes.  Finalization deletes
    them before publishing so a published release never carries a
    broken starter asset; a listing failure raises (fail closed)
    rather than publishing past an unverifiable asset set.
    """
    return [
        r["name"]
        for r in _paginated_asset_table(tag, repository, fresh=True)
        if r["state"] not in ("", "uploaded")
    ]


def remove_incomplete_assets(tag: str, repository: str) -> list[str]:
    """Delete starter (never-completed upload) assets; return removed."""
    names = list_incomplete_asset_names(tag, repository)
    if not names:
        return []
    return delete_assets(tag, repository, names)


def _paginated_asset_records(tag: str, repository: str) -> list[tuple[str, str]]:
    """(name, digest) for uploaded assets (see _paginated_asset_table).

    The REST asset objects carry the server-side ``sha256:`` digest
    of the stored bytes; the publish gate needs these digests to
    prove an uploaded integrity asset was not corrupted in transit
    (C4-12).  Assets predating the digest field report an empty
    digest, which callers treat as "unverifiable", never as a match.
    """
    return [
        (r["name"], r["digest"])
        for r in _uploaded_rows(_paginated_asset_table(tag, repository))
    ]


def _paginated_asset_sizes(tag: str, repository: str) -> list[tuple[str, int]]:
    """(name, size in bytes) for every asset (sweep accounting, W2-26)."""
    return [
        (r["name"], r["size"])
        for r in _paginated_asset_table(tag, repository)
    ]


def _draft_body(tag: str, repository: str) -> str:
    """The release body text (where ensure_draft stamps ownership).

    Resolved by numeric id: the by-tag endpoint 404s for drafts, and
    the bodies read here belong to drafts by definition.
    """
    result = run_readonly(
        [
            "gh", "api",
            f"repos/{repository}/releases/{_release_id(tag, repository)}",
            "--jq", ".body // \"\"",
        ],
    )
    if result.returncode != 0:
        raise ReleaseInfoError(
            f"Could not read the body of release {tag} in "
            f"{repository}: {(result.stderr or '').strip()}"
        )
    return result.stdout or ""


def _draft_owner(tag: str, repository: str) -> str | None:
    """The run id stamped into the draft body, or None when unstamped."""
    info = _cached_release_info(tag, repository)
    body = str(info.get("body") or "") if info is not None else ""
    if not body:
        body = _draft_body(tag, repository)
    for line in body.splitlines():
        line = line.strip()
        if line.startswith(DRAFT_OWNER_MARKER):
            return line[len(DRAFT_OWNER_MARKER):].strip() or None
    return None


def assert_draft_release(tag: str, repository: str) -> dict:
    """Fail fast when this run's tag is no longer a draft.

    Re-running failed jobs after the release was published
    (2026-12-26 run 51959119358 attempt 2) reuses the published
    tag: prepare/ensure succeeded in attempt 1 and do not re-run,
    so every re-run leg burned its download/build and only died
    at upload/collect against the non-draft release (39 failures,
    misleading issue updates).  The workflow runs this check as
    the first step of each leg job on run_attempt > 1, so a
    published tag stops the leg before any work, with the remedy
    named: dispatch a NEW run (fresh tag), do not re-run.  A
    still-draft tag (legitimate resume) passes unchanged.
    """
    info = release_info(tag, repository, fresh=True)
    if info is None:
        raise RuntimeError(
            f"Release {tag} does not exist in {repository}; "
            "refusing to start transfer work without the run's "
            "draft release. Dispatch a new run instead of "
            "re-running this one."
        )
    if not info.get("isDraft"):
        raise RuntimeError(
            f"Release {tag} is already published; refusing to "
            "re-run transfer work against a published release. "
            "Dispatch a new run (fresh tag) instead of re-running "
            "failed jobs of this run."
        )
    return info


def ensure_draft(
    tag: str, repository: str, *, title: str, run_owner: str = ""
) -> dict:
    """Create the per-run draft release, reusing an existing draft.

    Race safe: parallel callers may both observe "no release" and both try
    to create; the loser re-reads and reuses the winner's draft.  A
    published release with this tag is a hard error, never overwritten.

    Ownership (C4-08/C3-15): tags are minute-granular wall-clock, so a
    run dispatched in the same minute as a fast-failed run generates
    the SAME tag.  When ``run_owner`` is given, the creating run
    stamps it into the draft body, and reuse is refused when the
    existing draft carries a DIFFERENT run's stamp — adopting it
    would mix the dead run's APKs, build results and VT chunks into
    this run's release, self-consistently and undetectably.  An
    unstamped draft is refused as well (audit B-06): every draft the
    workflow creates is stamped, so an unstamped one was created
    outside the run discipline and is not adopted as a transfer hub.
    """
    last_error = ""
    for attempt in range(1, CREATE_ATTEMPTS + 1):
        info = release_info(tag, repository, fresh=True)
        if info is not None:
            if not info.get("isDraft"):
                raise RuntimeError(
                    f"Release {tag} already exists and is published; "
                    "refusing to reuse or overwrite it. Re-run the workflow "
                    "so a fresh tag is generated."
                )
            if run_owner:
                owner = _draft_owner(tag, repository)
                if owner is None:
                    raise RuntimeError(
                        f"Draft release {tag} carries no "
                        f"{DRAFT_OWNER_MARKER} stamp; refusing to "
                        "adopt an unstamped draft as this run's "
                        "transfer hub."
                    )
                if owner != run_owner:
                    raise RuntimeError(
                        f"Draft release {tag} belongs to run {owner}, "
                        f"not to this run ({run_owner}); refusing to "
                        "adopt another run's transfer hub, whose assets "
                        "would mix into this run's release. The stale "
                        "draft sweep removes the leftover once it is "
                        f"{MIN_STALE_DRAFT_AGE.days} day(s) old."
                    )
            return info
        notes = (
            "Build in progress. Assets are uploaded here during the "
            "run; transfer-only assets are removed before publishing."
        )
        if run_owner:
            notes += f"\n\n{DRAFT_OWNER_MARKER} {run_owner}"
        # A7-10: bind the tag to the commit that produced the shipped
        # tree.  Without --target the tag points at whatever the
        # default branch HEAD happens to be at creation time, which
        # need not be the tree the artifacts were built from.  When no
        # GITHUB_SHA is available (local operator use) the old
        # behaviour is kept and logged.
        target = os.getenv("GITHUB_SHA", "").strip()
        create_command = [
            "gh", "release", "create", tag,
            "--repo", repository,
            "--draft",
            "--title", title,
            "--notes", notes,
        ]
        if target:
            create_command += ["--target", target]
        else:
            print(
                "::warning::No GITHUB_SHA set; draft release "
                f"{tag} is not bound to a build commit"
            )
        created = run(create_command, check=False)
        if created.returncode == 0:
            _invalidate_release_cache(tag, repository)
            info = release_info(tag, repository, fresh=True)
            if info is not None:
                return info
            last_error = (
                "gh release create exited 0 but the draft was not "
                "visible on re-read"
            )
            detail = " ".join(
                (created.stderr or created.stdout or "").split()
            )[:500]
            if detail:
                last_error += f": {detail}"
        else:
            # Never swallow the gh error (2026-12-11 back run
            # 48699822775: five silent failures, no inner error in
            # the log, cause undiagnosable).  Surface it per attempt
            # and in the final RuntimeError below.
            detail = " ".join(
                (created.stderr or created.stdout or "").split()
            )[:500]
            last_error = (
                f"gh release create exited {created.returncode}"
                + (f": {detail}" if detail else " with no output")
            )
        print(
            f"::warning::Draft release {tag} creation attempt "
            f"{attempt}/{CREATE_ATTEMPTS} failed: {last_error}"
        )
        # Lost a creation race (or a transient error): loop and
        # re-read, with exponential backoff (HQ-L-20) so a short API
        # outage at run start does not abort the whole run.
        if attempt < CREATE_ATTEMPTS:
            time.sleep(min(30.0, 2.0 ** attempt) + random.uniform(0, 1))
    raise RuntimeError(
        f"Could not create or reuse draft release {tag}"
        + (f"; last error: {last_error}" if last_error else "")
    )


def _upload_timeout(path: Path) -> float:
    """Per-call subprocess timeout for one upload (HQ-H-31).

    The flat 300 s default defeated the retry loop for large APKs:
    a stall past 300 s raised TimeoutExpired OUTSIDE the retry
    conditions and killed the leg with zero of its 5 attempts used.
    The timeout therefore scales with file size (floor 300 s), and
    TimeoutExpired is a retryable failure below.  The cap is 600 s,
    not 1800 s: under ~12-way parallel draft uploads the upload
    call itself hangs with no progress (2026-12-11 front run
    48649207823: one Upload APK step burned the job's whole
    30-minute budget in a single attempt, so no retry ever ran and
    the leg was cancelled).  A hung attempt must die early enough
    for the retry loop — and the total deadline below — to work.
    """
    try:
        size_mb = path.stat().st_size / (1024 * 1024)
    except OSError:
        size_mb = 0.0
    return max(300.0, min(600.0, 300.0 + size_mb * 5.0))


# Total wall-clock budget for one file's upload attempts + backoff.
# Bounded well inside the 30-minute upload job timeout so a leg
# fails (and is excluded/reported) instead of being cancelled
# mid-upload with its status already recorded as success.
UPLOAD_TOTAL_BUDGET_SECONDS = 900.0


def _upload_files(tag: str, repository: str, paths: list[Path]) -> None:
    """Run one `gh release upload` for all paths, retrying transients.

    One invocation for the whole batch: gh resolves the release
    once and POSTs each file; per-file invocations re-paid the
    resolution (and our draft check) per file.  --clobber makes a
    whole-batch retry idempotent.
    """
    last_error: subprocess.CompletedProcess[str] | None = None
    last_timeout = False
    attempt = 0
    # C-2: a tail job that raised the write budget (create-release,
    # 3300s) waits out an hourly quota reset on upload too; matrix
    # legs keep the 900s cap inside their 30-minute job.
    deadline = time.monotonic() + max(
        UPLOAD_TOTAL_BUDGET_SECONDS, write_budget_seconds()
    )
    while True:
        attempt += 1
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        try:
            result = run(
                [
                    "gh", "release", "upload", tag,
                    *[str(path) for path in paths],
                    "--repo", repository,
                    "--clobber",
                ],
                check=False,
                timeout=min(
                    max(_upload_timeout(path) for path in paths),
                    remaining,
                ),
            )
        except subprocess.TimeoutExpired:
            # HQ-H-31: a timed-out upload is a transient failure,
            # not a fatal one — it consumes one attempt and retries
            # like any other transient error.
            last_timeout = True
            last_error = None
            result = None
        if result is not None:
            if result.returncode == 0:
                return
            last_error = result
            last_timeout = False
        detail = ""
        if last_error is not None:
            detail = (last_error.stderr or last_error.stdout or "")
        if _is_permanent_upload_detail(detail):
            # 2026-12-11: retrying a file_count 422 five times cost
            # every leg ~147 s and still lost the bundle.  Fail fast;
            # pruning (archive_job_logs --prune) is what reopens room.
            break
        rate_limited = _is_rate_limit_detail(detail)
        # Installation rate limits reset hourly; the short backoff
        # below cannot wait them out, so rate-limited uploads get
        # more attempts with long sleeps (2026-12-10 incident).
        limit = 10 if rate_limited else UPLOAD_ATTEMPTS
        if attempt >= limit:
            break
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        if rate_limited:
            # Bounded by the total deadline: sleeping out an hourly
            # quota inside a 30-minute job only converts a failed
            # leg into a cancelled one.
            time.sleep(min(remaining, 60.0 * 2 ** (attempt - 1)) + random.uniform(0, 30))
        else:
            # Exponential backoff with jitter: with ~94 matrix jobs
            # uploading transfer assets to one draft release, transient
            # (secondary) rate limits clear in tens of seconds, so the
            # old ~15 s linear window was the weakest link (HQ-2).
            time.sleep(min(remaining, min(60, 5 * 2 ** attempt) + random.uniform(0, 5)))
    names = ", ".join(path.name for path in paths)
    if last_timeout:
        raise RuntimeError(
            f"Failed to upload release asset(s) {names} to {tag}: "
            "every attempt timed out"
        )
    detail = (last_error.stderr or last_error.stdout or "").strip() if last_error else ""
    raise RuntimeError(
        f"Failed to upload release asset(s) {names} to {tag}: {detail}"
    )


def _upload_file(tag: str, repository: str, path: Path) -> None:
    _upload_files(tag, repository, [path])


def upload_assets(
    tag: str,
    repository: str,
    items: list[tuple[Path, str | None]],
) -> list[str]:
    """Upload several files in ONE gh invocation; return asset names.

    ``items`` is [(local path, asset name or None for the basename)].
    The draft-only rail (HQ-H-29) is checked once for the batch --
    from the per-process release_info cache when a fresh-enough
    proof exists, so a process that already resolved the draft
    (ensure_draft, a prior upload, collect) pays no extra read.
    Renames stage copies under the exact asset name (the `#label`
    form does not rename; see the module docstring).
    """
    if not items:
        return []
    proof = _DRAFT_PROOF.get((repository, tag))
    if proof is not None and time.monotonic() - proof <= _release_info_ttl():
        info: dict | None = {"isDraft": True}
    else:
        info = release_info(tag, repository)
    if info is None:
        raise RuntimeError(
            f"Release {tag} does not exist in {repository}; refusing "
            "to upload to a missing release."
        )
    if not info.get("isDraft"):
        raise RuntimeError(
            f"Release {tag} is already published; refusing to upload "
            f"asset(s) {', '.join(name or path.name for path, name in items)} "
            "to a non-draft release."
        )
    names = [name or path.name for path, name in items]
    if len(set(names)) != len(names):
        raise RuntimeError(
            f"Duplicate asset name(s) in one upload batch for {tag}: "
            + ", ".join(sorted({n for n in names if names.count(n) > 1}))
        )
    with tempfile.TemporaryDirectory(prefix="morphe-upload-") as tmp:
        staged_paths: list[Path] = []
        for (path, _name), name in zip(items, names):
            if name == path.name:
                staged_paths.append(path)
            else:
                staged = Path(tmp) / name
                shutil.copyfile(path, staged)
                staged_paths.append(staged)
        try:
            _upload_files(tag, repository, staged_paths)
        finally:
            # The asset set changed (or may have, on a partial
            # batch failure): cached listings are stale either way.
            _invalidate_release_cache(tag, repository)
    return names


def upload_asset(tag: str, repository: str, path: Path, *, asset_name: str | None = None) -> None:
    """Upload one file as a release asset (see upload_assets)."""
    upload_assets(tag, repository, [(path, asset_name)])


def _delete_retry_delay(error: subprocess.CalledProcessError | None) -> float:
    """Backoff before retrying a failed delete (W2-40).

    A plain transient failure waits the historical 5 s.  A failure
    whose output names a rate limit — GitHub's secondary limit is the
    binding constraint on the publish-time delete burst — waits far
    longer, honouring an explicit ``Retry-After`` value when gh
    surfaces one, so the retry does not immediately re-trip the limit.
    """
    detail = ""
    if error is not None:
        detail = ((error.stderr or "") or (error.stdout or "")).lower()
    match = re.search(r"retry[-\s]?after[:\s]+(\d+)", detail)
    if match:
        return min(300.0, max(5.0, float(match.group(1))))
    if "rate limit" in detail or "abuse" in detail or "too many requests" in detail:
        return 60.0 + random.uniform(0, 5)
    return 5.0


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
    One retry on a transient failure (rate-limit-aware backoff,
    W2-40); a persistent failure raises naming the asset, so the run
    stops before publishing with transfer assets still attached.
    """
    last_error: subprocess.CalledProcessError | None = None
    # C-2: a rate-limited delete waits out the quota reset within
    # the write budget instead of failing after one short retry;
    # other transient failures keep the historical single retry.
    deadline = time.monotonic() + write_budget_seconds()
    attempt = 0
    while True:
        attempt += 1
        try:
            run(
                [
                    "gh", "release", "delete-asset", tag, asset_name,
                    "--repo", repository,
                    "--yes",
                ]
            )
            _invalidate_release_cache(tag, repository)
            return
        except subprocess.CalledProcessError as exc:
            detail_text = ((exc.stderr or "") or (exc.stdout or "")).lower()
            if "not found" in detail_text or "404" in detail_text:
                return  # already gone: deletion is idempotent
            last_error = exc
            if _is_rate_limit_detail(detail_text):
                remaining = deadline - time.monotonic()
                delay = _rate_limit_delay(attempt, detail_text)
                if remaining <= 0 or delay >= remaining:
                    break
                time.sleep(delay)
                continue
            if attempt < 2:
                time.sleep(_delete_retry_delay(exc))
                continue
            break
    detail = ""
    if last_error is not None:
        detail = ((last_error.stderr or "") or (last_error.stdout or "")).strip()
    raise RuntimeError(
        f"Failed to delete asset {asset_name} from release {tag}"
        + (f": {detail}" if detail else "")
    )


# Publish-time deletion pacing (W2-40 / C7-04): finalization deletes
# ~730 transfer + withheld assets.  Issued as a tight serial burst
# they alone approach GitHub's secondary rate budget (~900 points/min
# on one endpoint); issued fully parallel they would blow through it.
# Deletions therefore run with a few workers but a shared pacer spaces
# the START of every call, and chunk pauses keep the sustained rate
# well under the budget while still finishing in minutes.
DELETE_ASSETS_WORKERS = 3
DELETE_ASSETS_MIN_INTERVAL = 0.6
DELETE_ASSETS_CHUNK_SIZE = 50
DELETE_ASSETS_CHUNK_PAUSE = 2.0


class _StartPacer:
    """Thread-safe spacing of call start times across workers."""

    def __init__(self, min_interval: float) -> None:
        self._min_interval = min_interval
        self._lock = threading.Lock()
        self._next_start = 0.0

    def wait(self) -> None:
        with self._lock:
            now = time.monotonic()
            start = max(now, self._next_start)
            self._next_start = start + self._min_interval
            delay = start - now
        if delay > 0:
            time.sleep(delay)


def _delete_asset_by_id(repository: str, asset_id: int, asset_name: str) -> None:
    """DELETE one asset by numeric REST id, with delete_asset retries.

    The id comes from the REST assets listing (numeric), never
    from ``gh release view`` (GraphQL node id -- run #10).  One
    API call per asset: ``gh release delete-asset`` additionally
    re-resolves the release and the asset by name on every call,
    which at ~200-700 deletions was a first-order quota spend.
    """
    last_error: subprocess.CalledProcessError | None = None
    deadline = time.monotonic() + write_budget_seconds()
    attempt = 0
    while True:
        attempt += 1
        try:
            run(
                [
                    "gh", "api", "-X", "DELETE",
                    f"repos/{repository}/releases/assets/{asset_id}",
                ]
            )
            return
        except subprocess.CalledProcessError as exc:
            detail_text = ((exc.stderr or "") or (exc.stdout or "")).lower()
            if "not found" in detail_text or "404" in detail_text:
                return  # already gone: deletion is idempotent
            last_error = exc
            if _is_rate_limit_detail(detail_text):
                remaining = deadline - time.monotonic()
                delay = _rate_limit_delay(attempt, detail_text)
                if remaining <= 0 or delay >= remaining:
                    break
                time.sleep(delay)
                continue
            if attempt < 2:
                time.sleep(_delete_retry_delay(exc))
                continue
            break
    detail = ""
    if last_error is not None:
        detail = ((last_error.stderr or "") or (last_error.stdout or "")).strip()
    raise RuntimeError(
        f"Failed to delete asset {asset_name} (id {asset_id})"
        + (f": {detail}" if detail else "")
    )


def delete_assets(
    tag: str,
    repository: str,
    names: list[str],
    *,
    workers: int = DELETE_ASSETS_WORKERS,
    min_interval: float = DELETE_ASSETS_MIN_INTERVAL,
    chunk_size: int = DELETE_ASSETS_CHUNK_SIZE,
    chunk_pause: float = DELETE_ASSETS_CHUNK_PAUSE,
) -> list[str]:
    """Delete many assets with a bounded, paced burst (W2-40).

    Unlike a serial loop that stops at the first failure, every name
    is attempted; if any deletion ultimately fails, a RuntimeError
    naming the failed assets is raised at the end — callers invoke
    this before publishing, so the fail-before-publish contract of
    ``delete_asset`` is preserved.  Returns the deleted names.
    """
    unique = sorted(set(names))
    if not unique:
        return []
    # One listing resolves every numeric id; deletes are then one
    # REST call each, with no per-asset release_info / name lookup.
    # A name absent from a successful listing is already gone
    # (idempotent).  If the listing itself fails, fall back to the
    # by-name gh path per asset -- slower, but deletion must not
    # depend on the listing when gh can resolve names itself.
    id_by_name: dict[str, int] | None = None
    try:
        # Reuse a just-fetched table (the listing the caller built
        # ``names`` from); only a name missing from it -- proof the
        # cache predates the caller's knowledge -- pays a fresh
        # listing, so "absent = already gone" stays sound.
        rows = _paginated_asset_table(tag, repository)
        id_by_name = {
            row["name"]: row["id"] for row in rows if row["id"] is not None
        }
        if any(name not in id_by_name for name in unique):
            rows = _paginated_asset_table(tag, repository, fresh=True)
            id_by_name = {
                row["name"]: row["id"]
                for row in rows if row["id"] is not None
            }
    except Exception as error:  # noqa: BLE001 - fallback below
        print(
            f"::warning::Asset listing for bulk delete of {tag} "
            f"failed ({error}); deleting by name instead."
        )
    pacer = _StartPacer(min_interval)
    failures: dict[str, Exception] = {}

    def _delete_one(name: str) -> None:
        pacer.wait()
        time.sleep(random.uniform(0, 0.25))
        if id_by_name is None:
            delete_asset(tag, repository, name)
        elif name in id_by_name:
            _delete_asset_by_id(repository, id_by_name[name], name)
        # else: absent from the listing = already deleted.

    for offset in range(0, len(unique), chunk_size):
        chunk = unique[offset:offset + chunk_size]
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = {pool.submit(_delete_one, name): name for name in chunk}
            for future in as_completed(futures):
                try:
                    future.result()
                except Exception as exc:  # noqa: BLE001 - aggregated below
                    failures[futures[future]] = exc
        print(
            f"Deleted {min(offset + chunk_size, len(unique)) - len(failures)}"
            f"/{len(unique)} asset(s) from release {tag} so far."
        )
        if offset + chunk_size < len(unique) and chunk_pause > 0:
            time.sleep(chunk_pause + random.uniform(0, 1))
    _invalidate_release_cache(tag, repository)
    if failures:
        sample = ", ".join(sorted(failures)[:5])
        raise RuntimeError(
            f"Failed to delete {len(failures)} asset(s) from release "
            f"{tag}: {sample}"
            + (" ..." if len(failures) > 5 else "")
        )
    return unique


def _cross_checked_asset_rows(
    tag: str, repository: str, *, fresh: bool = False
) -> tuple[list[dict], bool] | None:
    """Uploaded asset rows, view listing cross-checked vs paginated.

    Returns (rows, degraded) or None when the release does not
    exist.  The single-fetch ``gh release view`` listing is
    cross-checked against the paginated assets endpoint
    (RC-A A1-F01): a mismatch raises instead of letting an
    unlisted asset -- a transfer payload collect would never
    restore, or a VT-withheld APK the publish check would never
    see -- pass silently.  The cross-check is retried (AO2-X-06);
    only after all attempts fail does it degrade to the view
    listing (degraded=True), and then only below VIEW_ASSET_LIMIT
    where the view is complete by construction; at/above the
    limit it fails closed.  When the paginated listing succeeds
    IT is authoritative, with one consistency requirement
    (C4-01): below the limit any disagreement raises; at/above
    it the view is truncated by design, so only a view name
    missing from the paginated listing raises.
    """
    def view_asset_names(info: dict) -> list[str]:
        names = []
        for asset in info.get("assets") or []:
            # Exclude never-completed uploads when the view carries
            # the state (the by-id draft path does; gh release view
            # does not, and published releases carry no starter
            # records in practice -- finalization deletes them
            # before publishing).
            state = str(asset.get("state") or "")
            if state and state != "uploaded":
                print(
                    f"::warning::Asset {asset.get('name')} on release "
                    f"{tag} is in state {state!r} (upload never "
                    "completed); treating the leg as missing.",
                    flush=True,
                )
                continue
            names.append(str(asset.get("name") or ""))
        return names

    def inconsistency(
        rows: list[dict], view_names: list[str]
    ) -> str | None:
        """Why the two listings disagree, or None when they agree."""
        paginated = [row["name"] for row in rows]
        if sorted(paginated) == sorted(view_names):
            return None
        if len(view_names) >= VIEW_ASSET_LIMIT:
            phantom = sorted(set(view_names) - set(paginated))
            if not phantom:
                return None
            return (
                f"gh release view reports {len(phantom)} asset(s) "
                f"the paginated endpoint does not ({', '.join(phantom)})"
            )
        return (
            f"the paginated endpoint reports {len(paginated)} "
            f"asset(s) but gh release view reports {len(view_names)}"
        )

    info = release_info(tag, repository, fresh=fresh)
    if info is None:
        return None
    view_names = view_asset_names(info)
    rows: list[dict] | None = None
    last_error: ReleaseInfoError | None = None
    for attempt in range(1, ASSET_LIST_ATTEMPTS + 1):
        try:
            rows = _uploaded_rows(
                _paginated_asset_table(
                    tag, repository, fresh=fresh or attempt > 1
                )
            )
            break
        except ReleaseInfoError as error:
            last_error = error
            if attempt < ASSET_LIST_ATTEMPTS:
                time.sleep(5 * attempt)
    if rows is None:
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
        return (
            [{"id": None, "name": name, "digest": "", "state": "",
              "size": 0} for name in view_names],
            True,
        )
    problem = inconsistency(rows, view_names)
    if problem is not None and not fresh:
        # PDCA P-27: the two listings have different freshness --
        # the release view may come from the 60 s in-process cache
        # and the paginated table from the shared snapshot file
        # (TTL 300 s) written by an earlier step of this job, while
        # parallel leg jobs keep uploading to the same draft.  A
        # disagreement between two stale views is not evidence of
        # a broken listing, and failing closed on it killed
        # legitimate collects.  Re-fetch BOTH sides fresh (the
        # snapshot is invalidated so later steps do not reuse it)
        # and re-check once; only a disagreement between two fresh
        # listings still fails closed.
        print(
            f"::warning::Asset listing of release {tag} disagrees "
            f"between cached views ({problem}); re-fetching both "
            "listings fresh before deciding.",
            flush=True,
        )
        _invalidate_release_cache(tag, repository)
        fresh_info = release_info(tag, repository, fresh=True)
        if fresh_info is None:
            return None
        view_names = view_asset_names(fresh_info)
        rows = _uploaded_rows(
            _paginated_asset_table(tag, repository, fresh=True)
        )
        problem = inconsistency(rows, view_names)
    if problem is not None:
        raise ReleaseInfoError(
            f"Asset listing of release {tag} is inconsistent: "
            f"{problem}. Refusing to act on a possibly incomplete "
            "listing."
        )
    return rows, False


def list_asset_names(
    tag: str, repository: str, *, fresh: bool = False
) -> list[str]:
    """Asset names on the release; [] only when it does not exist."""
    checked = _cross_checked_asset_rows(tag, repository, fresh=fresh)
    if checked is None:
        return []
    rows, _degraded = checked
    return [row["name"] for row in rows]


def list_asset_records(
    tag: str, repository: str, *, fresh: bool = False
) -> list[tuple[str, str | None]]:
    """(name, ``sha256:`` digest or None) for every asset on the release.

    Names and digests come from the SAME cross-checked paginated
    listing (one walk, not two).  A degraded listing (paginated
    endpoint unavailable) raises instead of returning digest-less
    records: the publish gate uses these digests to verify
    integrity assets, and an unverifiable asset must fail closed,
    never pass on a missing value (C4-12).  An asset whose stored
    record carries no digest maps to None, which callers likewise
    treat as unverifiable.
    """
    checked = _cross_checked_asset_rows(tag, repository, fresh=fresh)
    if checked is None:
        return []
    rows, degraded = checked
    if degraded and rows:
        raise ReleaseInfoError(
            f"Could not fetch asset digests for release {tag} "
            "(paginated listing unavailable); refusing to treat its "
            "assets as verified."
        )
    return [(row["name"], row["digest"] or None) for row in rows]


def _asset_id(tag: str, repository: str, asset_name: str) -> int | None:
    """The numeric REST id of one asset (memoized listing)."""
    key = (tag, repository)
    if key not in _asset_id_cache:
        _paginated_asset_table(tag, repository)
    asset_id = _asset_id_cache.get(key, {}).get(asset_name)
    if asset_id is None:
        # Uploaded after the cached listing: one fresh listing
        # before declaring the asset absent.
        _paginated_asset_table(tag, repository, fresh=True)
        asset_id = _asset_id_cache.get(key, {}).get(asset_name)
    return asset_id


def _download_asset_by_id(repository: str, asset_id: int, destination: Path) -> str | None:
    """Download one asset by numeric id; None on success, else detail.

    The REST asset endpoint redirects to a signed URL; `gh api`
    follows it and streams the bytes to stdout, which is captured
    binary-safe (the text-mode ``run`` helper would corrupt APK
    bytes).  Used when the by-tag download reports "not found" —
    the draft case: by-tag resolution 404s for drafts even though
    the assets exist.
    """
    destination.parent.mkdir(parents=True, exist_ok=True)
    _count_api_call(
        ["gh", "api", f"repos/{repository}/releases/assets/{asset_id}"]
    )
    try:
        with destination.open("wb") as handle:
            result = subprocess.run(
                [
                    "gh", "api",
                    f"repos/{repository}/releases/assets/{asset_id}",
                    "--header", "Accept: application/octet-stream",
                ],
                stdout=handle,
                stderr=subprocess.PIPE,
                timeout=1800,
            )
    except subprocess.TimeoutExpired:
        return "download by asset id timed out"
    except OSError as exc:
        return f"download by asset id could not start: {exc}"
    if result.returncode != 0:
        return (
            (result.stderr or b"").decode("utf-8", "replace").strip()
            or f"gh api exited {result.returncode}"
        )
    if not destination.is_file() or destination.stat().st_size == 0:
        return "no bytes arrived on download by asset id"
    return None


def _try_download_by_id(
    tag: str, repository: str, asset_name: str, destination: Path
) -> tuple[bool, str]:
    """One numeric-id download attempt; (True, "") or (False, detail)."""
    try:
        asset_id = _asset_id(tag, repository, asset_name)
    except ReleaseInfoError as error:
        return False, f"asset id resolution failed: {error}"
    if asset_id is None:
        return False, f"asset {asset_name} not listed on release {tag}"
    id_error = _download_asset_by_id(repository, asset_id, destination)
    if id_error is None:
        return True, ""
    return False, f"download by asset id {asset_id} failed: {id_error}"


def download_asset(tag: str, repository: str, asset_name: str, destination: Path) -> None:
    """Download one asset, with bounded retries and backoff (HQ-H-31).

    Collect restores ~700-1,000 assets during finalization; the old
    single-attempt implementation let ONE transient error abort the
    whole 300-minute job.  Every failure mode — non-zero exit,
    subprocess timeout, or a zero exit that produced no file — is
    retried up to DOWNLOAD_ATTEMPTS times with exponential backoff;
    only a persistent failure raises.
    """
    destination.parent.mkdir(parents=True, exist_ok=True)
    last_detail = ""
    attempt = 0
    while True:
        attempt += 1
        result = None
        if (repository, tag) in _KNOWN_DRAFT_RELEASES:
            # Known draft: the by-tag probe can only 404.  Go
            # straight to the numeric-id download (2026-12-11 back
            # run 48704819352: per-asset doomed probes helped drain
            # the installation quota at collect).
            ok, last_detail = _try_download_by_id(
                tag, repository, asset_name, destination
            )
            if ok:
                return
        else:
            try:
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
            except subprocess.TimeoutExpired:
                last_detail = "download timed out"
                result = None
            if (
                result is not None
                and result.returncode != 0
                and "not found" in (result.stderr or result.stdout or "").lower()
            ):
                # By-tag resolution 404s for DRAFT releases: the
                # release and the asset may well exist.  Resolve the
                # asset's numeric id (drafts are visible in the
                # releases list) and download by id instead of
                # retrying a lookup that can never succeed.  From
                # here on this process knows it is a draft, so later
                # assets/attempts skip the probe entirely.
                _KNOWN_DRAFT_RELEASES.add((repository, tag))
                ok, detail = _try_download_by_id(
                    tag, repository, asset_name, destination
                )
                if ok:
                    return
                last_detail = (
                    f"by-tag download reported not found; {detail}"
                )
                result = None
        if result is not None and result.returncode == 0:
            downloaded = destination.parent / asset_name
            if downloaded != destination and downloaded.is_file():
                downloaded.replace(destination)
            if destination.is_file():
                return
            # `gh release download` exits non-zero when nothing
            # matches, but a zero exit with no file on disk must not
            # slip through: run #9 showed that a silent empty restore
            # fails the run far downstream with a misleading error.
            last_detail = "no file appeared on disk after a zero exit"
        elif result is not None:
            last_detail = (result.stderr or result.stdout or "").strip()
        rate_limited = _is_rate_limit_detail(last_detail)
        # Check Build Viability died 2026-12-10 on an installation
        # rate limit after 4 short-backoff attempts; rate-limited
        # downloads wait out the hourly quota like read-only calls.
        limit = 10 if rate_limited else DOWNLOAD_ATTEMPTS
        if attempt >= limit:
            break
        if rate_limited:
            _rate_limit_sleep(attempt)
        else:
            time.sleep(min(60, 5 * 2 ** attempt) + random.uniform(0, 5))
    raise RuntimeError(
        f"Failed to download asset {asset_name} from {tag} after "
        f"{attempt} attempt(s): {last_detail}"
    )


LAYOUTS: dict[str, dict[str, str]] = {
    # Layout used by build.yml jobs (identical to the old artifact layout).
    "build": {
        "apks": "all-apks",
        "build-results": "build-results",
        "download-results": "download-results",
        "vt-chunks": "vt-chunks",
        "base-inputs": "base-input-artifacts",
        "base-manifests": "base-manifest-artifacts",
        "provider-outcomes": "provider-outcomes",
        "vt-usage": "vt-usage",
        "signer-observations": "signer-observations",
    },
    # Layout used by operations.yml rebuild-release-details, whose
    # generator reads details-input/{build,download,base}.
    "details": {
        "build-results": "details-input/build",
        "download-results": "details-input/download",
        "base-inputs": "details-input/base",
    },
}

GROUPS = (
    "apks",
    "build-results",
    "download-results",
    "vt-chunks",
    "base-inputs",
    "base-manifests",
    "provider-outcomes",
    "vt-usage",
    "signer-observations",
)

# E4-01: the details layout's only consumer of the base inputs is
# generate_release_details._load_origins, which reads origin.json
# (apk-sources.json arrives via a different transfer kind).  The
# base-input payload also carries the base APK bytes themselves —
# restoring them for a details rebuild downloads gigabytes to read
# two small JSON files, the W2-41 pattern in a second location.
# In the details layout, collect therefore restores only these
# filenames from base-input assets.
DETAILS_BASE_INPUT_FILES = frozenset({"origin.json", "manifest.json"})


def restore_leg_meta_bundle(
    bundle_path: Path,
    app: str,
    source: str,
    root: Path,
    *,
    only: set[str] | None = None,
) -> dict[str, int]:
    """Restore one leg-meta bundle from a workflow artifact.

    Same placements and mirrors as collect_assets (build layout),
    so a same-run consumer restoring from the artifact sees the
    exact tree a draft collect would have produced -- without the
    asset-table pagination and per-bundle asset download the draft
    collect pays per job (2026-12-11 reduction, item 2).  The
    bundle bytes are the exact copy upload_transfer_bundle wrote
    after the draft upload succeeded, and read_transfer_bundle
    verifies manifest + digests before anything is placed.  The
    draft copy remains for resume-from-draft, where artifacts of
    the original run no longer exist.
    """
    dirs = LAYOUTS["build"]
    wanted = {
        group for group in GROUPS if only is None or group in only
    }
    counts: dict[str, int] = {}
    entries = read_transfer_bundle(bundle_path, BUNDLE_LEG_META)

    def place(group: str, target: Path, data: bytes) -> None:
        target.parent.mkdir(parents=True, exist_ok=True)
        if not target.is_file() or target.read_bytes() != data:
            target.write_bytes(data)
        counts[group] = counts.get(group, 0) + 1

    for kind, filename, data in entries:
        if kind == KIND_APK_SOURCES:
            if "apks" in wanted:
                place(
                    "apks",
                    root / dirs["apks"] / f"apk-{app}-{source}"
                    / "apk-sources.json",
                    data,
                )
            continue
        if kind == KIND_BASE_INPUT:
            if "base-inputs" in wanted:
                target = (
                    root / dirs["base-inputs"]
                    / f"base-input-{app}-{source}" / filename
                )
                place("base-inputs", target, data)
                mirror = (
                    root / "base-apk-inputs"
                    / f"base-input-{app}-{source}" / filename
                )
                mirror.parent.mkdir(parents=True, exist_ok=True)
                mirror.write_bytes(data)
            if filename == "manifest.json" and "base-manifests" in wanted:
                place(
                    "base-manifests",
                    root / dirs["base-manifests"]
                    / f"base-input-{app}-{source}" / filename,
                    data,
                )
                mirror = (
                    root / "base-apk-inputs"
                    / f"base-input-{app}-{source}" / filename
                )
                mirror.parent.mkdir(parents=True, exist_ok=True)
                mirror.write_bytes(data)
            continue
        group = KIND_GROUPS.get(kind)
        if group is None or group not in wanted:
            continue
        if group in ("vt-chunks", "vt-usage", "signer-observations"):
            # Per-pair directory: every leg's VT usage / signer
            # observation delta shares one filename, so a flat
            # restore would keep only the last leg's delta.
            target = root / dirs[group] / f"{app}-{source}" / filename
        else:
            target = root / dirs[group] / filename
        place(group, target, data)
        if group in ("build-results", "download-results"):
            merged = root / "failure-results" / filename
            merged.parent.mkdir(parents=True, exist_ok=True)
            merged.write_bytes(data)
    return counts


def _local_build_status_complete(
    status_dir: Path, app: str, source: str
) -> bool:
    """True when ``status_dir`` already holds this pair's full status.

    Complete means both payload files the build-status bundle
    carries -- the report JSON (parseable, naming exactly this
    pair) and the status text -- are present locally, which is
    the proof collect needs before skipping the bundle download
    (PDCA P-24).  Anything less downloads the bundle as before.
    """
    report_path = status_dir / f"{app}-{source}.json"
    text_path = status_dir / f"{app}-{source}-build.txt"
    if not report_path.is_file() or not text_path.is_file():
        return False
    if text_path.stat().st_size == 0:
        return False
    try:
        payload = json.loads(report_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return False
    return (
        isinstance(payload, dict)
        and str(payload.get("app_name") or "") == app
        and str(payload.get("source") or "") == source
    )


def collect_assets(
    tag: str,
    repository: str,
    root: Path,
    *,
    only: set[str] | None = None,
    layout: str = "build",
    pair: tuple[str, str] | None = None,
    skip_leg_meta_bundles: bool = False,
) -> dict[str, list[Path]]:
    """Download transfer + APK assets into a legacy artifact layout.

    ``only`` restricts which groups are fetched (default: all), so a
    reporting job does not download hundreds of MB of APKs just to read
    status files.  In the build layout, status files are additionally
    merged into ``failure-results/`` (the old ``*-status-*`` merged
    download) and base inputs are mirrored into ``base-apk-inputs/``
    (the persist job's second download location).  The base-manifests
    group (W2-41) carries only each leg's ``manifest.json`` -- derived
    from the base-input manifest entry, legacy or base-meta bundle
    (LEG-02) -- and mirrors into the same ``base-apk-inputs/``
    location, so consumers that need manifests only (the VT gate, the
    persist snapshot) never download the base APKs themselves.
    Aggregated bundle assets are unpacked transparently into the same
    layout; legacy per-file transfer assets restore as before.  In
    the details
    layout, the consolidated ``virustotal_base_results.json`` asset is
    fetched to ``root`` as well.

    ``skip_leg_meta_bundles``: the caller already restored the
    leg-meta payloads from same-run workflow artifacts
    (restore_leg_meta_bundle), so leg-meta bundle assets are not
    downloaded again; the apk-sources invariant below accepts the
    caller's restore as its proof.  Legacy bundles and every
    other asset restore exactly as before, and a caller that
    cannot prove a complete artifact restore must not pass it
    (resume-from-draft never does).

    ``pair`` (audit AC-01) restricts the restore to one (app, source)
    matrix leg's transfer assets, so a per-leg consumer (the slim
    build-apps job) downloads only its own base input instead of every
    leg's.  Plain-named assets carry no pair in their name and are
    never restored under a pair filter.
    """
    dirs = LAYOUTS[layout]
    if only is not None:
        # Fail closed on a misspelled group (2026-12-11 front run
        # 48623970430): the create-release collect asked for
        # "download-status" -- a payload KIND, not the
        # "download-results" GROUP -- so no download records were
        # restored and check_release_assets refused the release for
        # the download-failed threads leg.  An unknown name must
        # never silently restore nothing.
        unknown = sorted(set(only) - set(GROUPS))
        if unknown:
            hints = ", ".join(
                f"{name!r} is a payload kind; its collect group is "
                f"{KIND_GROUPS[name]!r}"
                if name in KIND_GROUPS
                else repr(name)
                for name in unknown
            )
            raise ValueError(
                f"collect --only names unknown group(s): {hints}. "
                f"Valid groups: {', '.join(GROUPS)}."
            )
        unavailable = sorted(set(only) - set(dirs))
        if unavailable:
            raise ValueError(
                f"collect --only group(s) {', '.join(unavailable)} "
                f"are not available in layout {layout!r} "
                f"(available: {', '.join(sorted(dirs))})."
            )
    wanted = {
        group for group in GROUPS if group in dirs and (only is None or group in only)
    }
    if "apks" in wanted and "build-results" in dirs:
        # Attribution dependency (2026-12-11 recovery 48714391838):
        # plain APK assets carry no pair in their name; only the
        # build-status records say which (app, source) produced each
        # output.  A collect that asked for apks without
        # build-results restored every APK under unattributed/, so
        # no pair could be attributed and excluded APKs could be
        # published.  apks therefore always pulls build-results
        # with it.
        if "build-results" not in wanted:
            print(
                "Collect: apks requested without build-results; "
                "including build-results for APK attribution.",
                flush=True,
            )
        wanted.add("build-results")
    names = list_asset_names(tag, repository)
    listed_count = len(names)
    print(
        f"Collect: release {tag} in {repository} lists "
        f"{listed_count} asset(s) (layout={layout}"
        + (f", pair={pair[0]}/{pair[1]}" if pair is not None else "")
        + ").",
        flush=True,
    )
    if pair is not None:
        pair_app, pair_source = pair
        names = [
            name
            for name in names
            if (parsed_name := parse_transfer_asset_name(name)) is not None
            and parsed_name[1] == pair_app
            and parsed_name[2] == pair_source
        ]
        if not names and listed_count:
            raise RuntimeError(
                f"Collect from release {tag} in {repository} found "
                f"{listed_count} asset(s) but none for pair "
                f"{pair_app}/{pair_source}. The leg's transfer "
                "uploads did not land; refusing to report an empty "
                "collect as success."
            )
    collected: dict[str, list[Path]] = {group: [] for group in GROUPS}
    if layout == "build":
        # Resume path (C4-07/C3-10): when the release is already
        # PUBLISHED, finalization completed in the earlier attempt —
        # transfer assets were removed before publishing, so there is
        # nothing to collect, and the draft-only invariants below
        # (APKs imply their apk-sources payload) do not hold.  Return
        # empty groups so a re-run can proceed to create_release's
        # published-release resume instead of dying here.  A failed
        # lookup degrades to the strict draft behavior below (with a
        # warning): strict is always safe, just not resumable.
        lookup_failed = False
        try:
            info = release_info(tag, repository)
        except ReleaseInfoError as error:
            print(
                f"::warning::Could not read release {tag} to check "
                f"for the resume path: {error}. Continuing with the "
                "strict draft checks.",
                flush=True,
            )
            info = None
            lookup_failed = True
        if info is None and not lookup_failed:
            # release_info returns None only for a genuine absence
            # (by-tag "not found" AND absent from the releases list,
            # drafts included).  Proceeding would restore nothing and
            # exit 0 — the silent empty that killed run 48503848673's
            # build stage.  Fail here, where the cause is visible.
            raise RuntimeError(
                f"Collect from release {tag} in {repository} cannot "
                "proceed: the release could not be resolved (by-tag "
                "lookup reported not found and the tag does not "
                "appear in the repository release list). Refusing to "
                "report an empty collect as success."
            )
        if info is not None:
            print(
                f"Collect: resolved release {tag} in {repository} "
                f"(id {info.get('id', 'unknown')}, "
                f"draft={bool(info.get('isDraft'))}).",
                flush=True,
            )
        if info is not None and not info.get("isDraft"):
            print(
                f"::warning::Release {tag} is already published; "
                "collect has nothing to restore for the resume path.",
                flush=True,
            )
            return collected
        if not names:
            raise RuntimeError(
                f"Collect from release {tag} in {repository} found "
                "0 asset(s) on a release that exists. A transfer "
                "draft at collect time always holds the run's "
                "assets; refusing to report an empty collect as "
                "success."
            )
    if "apks" in wanted:
        # Invariant of the build job: the apk-sources upload precedes the
        # build, and the APK upload requires a successful build, so a draft
        # holding APKs always holds its apk-sources payload -- as a legacy
        # ci-transfer-apk-sources asset or inside the base-meta bundle
        # (LEG-02).  Run #9 broke this: `gh release upload file#name` sets
        # a label, not the name, so the transfer assets landed under plain
        # basenames and collect silently restored only the APK.  Fail here,
        # loudly, instead of restoring unattributed APKs and failing
        # downstream.
        apk_names = [name for name in names if name.endswith(".apk")]
        has_apk_sources = any(
            (parsed := parse_transfer_asset_name(name)) is not None
            and (
                parsed[0] == KIND_APK_SOURCES
                or (
                    parsed[0] == KIND_BUNDLE
                    and parsed[3] in (BUNDLE_BASE_META, BUNDLE_LEG_META)
                )
            )
            for name in names
        )
        if apk_names and not has_apk_sources and not skip_leg_meta_bundles:
            if "SHA256SUMS.txt" in names:
                # Stripped-draft recovery (HQ-H-33): finalization
                # already ran once — it uploaded SHA256SUMS.txt and
                # then removed the transfer assets, and the publish
                # step failed.  The payload (APK) assets are all
                # still here, so re-collect must be possible; the
                # missing apk-sources payload only means per-app
                # attribution falls back to what the re-run's own
                # steps regenerate.  Fail-closed here made the
                # stripped draft unrecoverable except by a brand-new
                # full run.
                print(
                    f"::warning::Draft release {tag} carries "
                    "SHA256SUMS.txt but no transfer assets: it was "
                    "stripped by an earlier finalization attempt. "
                    "Restoring its payload assets for recovery.",
                    flush=True,
                )
            else:
                raise RuntimeError(
                    f"Draft release {tag} has {len(apk_names)} APK asset(s) but "
                    "no ci-transfer-apk-sources asset and no base-meta/"
                    "leg-meta bundle. The build jobs' transfer uploads did not land "
                    "under their transfer names, so per-app attribution is "
                    "unavailable. Refusing to restore APKs without it."
                )
        # PDCA P-25: a draft created before successful legs uploaded
        # their build-status bundle alongside the patched APK
        # (2026-12-15) carries plain APKs and leg-meta bundles but
        # no build-status payload at all, so no APK can be
        # attributed to its (app, source) pair and a resume can
        # never publish from it.  That used to surface only as a
        # generic "nothing publishable was collected" after every
        # APK landed in unattributed/, inviting repeated resume
        # attempts against a draft that cannot succeed.  Name the
        # cause and the remedy here, where both are provable.
        # Local build-status files (the same-run leg-status
        # artifact hand-off) attribute the APKs just as well, and a
        # stripped draft (SHA256SUMS present) recovers through its
        # integrity assets, so neither is refused.
        has_build_status = any(
            (parsed := parse_transfer_asset_name(name)) is not None
            and (
                parsed[0] == KIND_BUILD_STATUS
                or (
                    parsed[0] == KIND_BUNDLE
                    and parsed[3] == BUNDLE_BUILD_STATUS
                )
            )
            for name in names
        )
        local_status_dir = root / dirs.get("build-results", "build-results")
        has_local_status = local_status_dir.is_dir() and any(
            local_status_dir.glob("*.json")
        )
        if (
            apk_names
            and not has_build_status
            and not has_local_status
            and "SHA256SUMS.txt" not in names
        ):
            raise RuntimeError(
                f"Draft release {tag} carries {len(apk_names)} plain "
                "APK asset(s) but no build-status bundle or "
                "build-status transfer asset, so no APK can be "
                "attributed to its (app, source) pair. This draft "
                "predates the build-status bundle upload "
                "(2026-12-15), or its build-status uploads never "
                "landed; resume-from-draft cannot publish from it "
                "and retrying the resume will not change that. "
                "Rebuild the apps in a normal run instead."
            )
    # Every listed transfer asset in a wanted group must end up on disk at
    # its expected path.  Run #9's collect exited 0 having restored only
    # the APK: the transfer assets had been uploaded under their plain
    # basenames (gh's `file#label` sets a label, not the name), so the
    # name-based matching skipped them all silently and the run failed far
    # downstream with a misleading error.  Reconcile loudly instead.
    # A bundle asset maps to several expected paths (one per restored
    # entry); a legacy asset maps to one (plus the derived
    # base-manifests copy of a base-input manifest).
    expected: dict[str, list[Path]] = {}
    placed_target_digests: dict[Path, str] = {}
    placed_entries: set[tuple[str, str, str]] = set()
    # Pairs still carrying a legacy duplicate base-manifest asset:
    # that asset stays authoritative for the base-manifests group
    # (exact legacy semantics), and the base-input manifest does
    # not also derive into the group -- in a manifest-only collect
    # it is not even downloaded, as before aggregation.
    legacy_base_manifest_pairs = {
        (parsed[1], parsed[2])
        for name in names
        if (parsed := parse_transfer_asset_name(name)) is not None
        and parsed[0] == KIND_BASE_MANIFEST
    }
    collected_targets: set[tuple[str, Path]] = set()

    def targets_for(
        kind: str, app: str, source: str, filename: str
    ) -> list[tuple[str, Path]]:
        """(group, target) placements for one payload entry."""
        if kind == KIND_APK_SOURCES:
            if "apks" not in wanted:
                return []
            return [(
                "apks",
                root / dirs["apks"] / f"apk-{app}-{source}" / "apk-sources.json",
            )]
        if kind == KIND_BASE_INPUT:
            placements: list[tuple[str, Path]] = []
            if "base-inputs" in wanted and not (
                layout == "details"
                and filename not in DETAILS_BASE_INPUT_FILES
            ):
                # E4-01: in the details layout the base APK bytes are
                # never restored (see DETAILS_BASE_INPUT_FILES) -- the
                # details generator never opens them.  The base APK
                # travels unbundled, so skipping it here also skips
                # its download entirely.
                placements.append((
                    "base-inputs",
                    root / dirs["base-inputs"]
                    / f"base-input-{app}-{source}" / filename,
                ))
            if (
                filename == "manifest.json"
                and "base-manifests" in wanted
                and (app, source) not in legacy_base_manifest_pairs
            ):
                # Derived base-manifests placement (LEG-02): the old
                # duplicate base-manifest asset is gone; the manifest
                # entry of base-input (legacy asset or base-meta
                # bundle) also lands where manifest-only consumers
                # (the VT gate, the persist snapshot) read it, without
                # downloading the base APK (W2-41).
                placements.append((
                    "base-manifests",
                    root / dirs["base-manifests"]
                    / f"base-input-{app}-{source}" / filename,
                ))
            return placements
        group = KIND_GROUPS.get(kind)
        if group is None or group not in wanted:
            return []
        if group in ("vt-chunks", "vt-usage", "signer-observations"):
            # Per-pair directory: every leg's VT usage / signer
            # observation delta shares one filename, so a flat
            # restore would keep only the last leg's delta.
            target = root / dirs[group] / f"{app}-{source}" / filename
        elif group in ("base-inputs", "base-manifests"):
            target = (
                root / dirs[group] / f"base-input-{app}-{source}" / filename
            )
        else:
            target = root / dirs[group] / filename
        return [(group, target)]

    def bundle_needed(bundle_filename: str) -> bool:
        """Whether a bundle can hold anything this collect wants.

        Decided from the registry and the asset name alone, before
        any download: selective collects stay selective (a
        build-results-only collect downloads no other bundle, and
        no collect ever downloads the unbundled base APK unless
        base-inputs is wanted in the build layout).
        """
        for kind in TRANSFER_BUNDLES[bundle_filename]:
            if kind == KIND_APK_SOURCES and "apks" in wanted:
                return True
            if kind == KIND_BASE_INPUT and (
                "base-inputs" in wanted or "base-manifests" in wanted
            ):
                return True
            if KIND_GROUPS.get(kind) in wanted:
                return True
        return False

    # One entry = (asset name, app, source, kind, filename, bytes).
    # Bytes are None for legacy per-file assets not yet downloaded;
    # bundle entries arrive verified by read_transfer_bundle.
    entries: list[tuple[str, str, str, str, str, bytes | None]] = []
    collect_failures: list[str] = []
    with tempfile.TemporaryDirectory(prefix="morphe-collect-") as staging:
        staging_dir = Path(staging)
        for name in names:
            bundle = parse_bundle_asset_name(name)
            if bundle is None:
                continue
            app, source, bundle_filename = bundle
            if bundle_filename not in TRANSFER_BUNDLES:
                # Unknown bundle: quarantine this leg (downstream
                # exclusion names it unreported) instead of refusing
                # the whole collect (2026-12-11 fundamental rule).
                print(f"::warning::Unknown transfer bundle {name} "
                      "quarantined; its leg will be excluded.")
                collect_failures.append(name)
                continue
            if skip_leg_meta_bundles and bundle_filename == BUNDLE_LEG_META:
                continue
            if not bundle_needed(bundle_filename):
                continue
            if bundle_filename == BUNDLE_BUILD_STATUS and _local_build_status_complete(
                root / dirs.get("build-results", "build-results"),
                app,
                source,
            ):
                # PDCA P-24: successful legs now upload the
                # build-status bundle to the draft (for resume)
                # AND hand the same files to same-run consumers as
                # a leg-status workflow artifact, which the
                # create-release job restores into build-results/
                # before this collect.  Re-downloading every
                # successful leg's bundle from the draft undid the
                # hybrid hand-off's API saving (~1 call per leg).
                # Skip only when the local copy is provably this
                # pair's complete status (report JSON naming the
                # pair plus the status text); a leg whose artifact
                # restore missed still downloads its bundle, and
                # resume-from-draft (fresh workspace, nothing
                # local) downloads exactly as before.
                print(
                    f"Collect: build-status for {app}/{source} "
                    "already restored locally; skipping the draft "
                    "bundle download.",
                    flush=True,
                )
                if layout == "build":
                    status_dir = root / dirs["build-results"]
                    merged = root / "failure-results"
                    merged.mkdir(parents=True, exist_ok=True)
                    for local_name in (
                        f"{app}-{source}.json",
                        f"{app}-{source}-build.txt",
                    ):
                        local_file = status_dir / local_name
                        if local_file.is_file():
                            shutil.copyfile(
                                local_file, merged / local_name
                            )
                continue
            downloaded = staging_dir / name
            try:
                download_asset(tag, repository, name, downloaded)
                bundle_entries = read_transfer_bundle(
                    downloaded, bundle_filename
                )
            except Exception as error:  # noqa: BLE001 - quarantine leg
                if pair is not None:
                    raise
                print(f"::warning::Bundle {name} quarantined "
                      f"({error}); its leg will be excluded.")
                collect_failures.append(name)
                continue
            for kind, filename, data in bundle_entries:
                entries.append((name, app, source, kind, filename, data))
        for name in names:
            if not name or name == "virustotal-cache-v1.json":
                continue
            parsed = parse_transfer_asset_name(name)
            if parsed is None or parsed[0] == KIND_BUNDLE:
                continue
            kind, app, source, filename = parsed
            entries.append((name, app, source, kind, filename, None))

        def place_entry(
            asset_name: str,
            app: str,
            source: str,
            kind: str,
            filename: str,
            data: bytes | None,
        ) -> list[Path]:
            """Restore one entry to its layout target(s); return them."""
            placements = targets_for(kind, app, source, filename)
            if not placements:
                return []
            targets = [target for _group, target in placements]
            entry_key = (asset_name, kind, filename)
            if entry_key in placed_entries:
                # Already restored by an earlier phase (apk-sources /
                # build-status pre-passes); do not download it again.
                return targets
            placed_entries.add(entry_key)
            for target in targets:
                expected.setdefault(asset_name, [])
                if target not in expected[asset_name]:
                    expected[asset_name].append(target)
            if data is None and filename.lower().endswith(APK_ARCHIVE_SUFFIXES):
                # The unbundled base APK: download straight to its
                # target instead of staging hundreds of MB in memory.
                for _group, target in placements:
                    if target not in placed_target_digests:
                        download_asset(tag, repository, asset_name, target)
                        placed_target_digests[target] = asset_name
                        if layout == "build" and _group == "base-inputs":
                            # Preserve the legacy base-apk-inputs
                            # mirror exactly (disk copy, not memory).
                            mirror = (
                                root / "base-apk-inputs"
                                / f"base-input-{app}-{source}" / filename
                            )
                            mirror.parent.mkdir(
                                parents=True, exist_ok=True
                            )
                            if target.is_file():
                                shutil.copyfile(target, mirror)
            else:
                if data is None:
                    staged = staging_dir / asset_name
                    download_asset(tag, repository, asset_name, staged)
                    if not staged.is_file():
                        # Reconciled by the expected/missing check
                        # below, with the asset named.
                        return targets
                    data = staged.read_bytes()
                digest = hashlib.sha256(data).hexdigest()
                for _group, target in placements:
                    previous = placed_target_digests.get(target)
                    if previous is not None and previous != digest:
                        # Mixed draft (bundle + legacy copy of the
                        # same payload) whose copies disagree: which
                        # one is authoritative is unknowable, so fail
                        # instead of silently picking one.
                        raise RuntimeError(
                            f"Collect from draft release {tag} found "
                            f"conflicting copies of {kind}/{filename} "
                            f"for {app}/{source} (asset {asset_name}); "
                            "refusing to restore either."
                        )
                    placed_target_digests[target] = digest
                    target.parent.mkdir(parents=True, exist_ok=True)
                    if not target.is_file() or target.read_bytes() != data:
                        target.write_bytes(data)
                    if layout == "build" and _group in (
                        "build-results", "download-results"
                    ):
                        merged = root / "failure-results" / filename
                        merged.parent.mkdir(parents=True, exist_ok=True)
                        merged.write_bytes(data)
                    if layout == "build" and _group in (
                        "base-inputs", "base-manifests"
                    ):
                        # W2-41 mirror: the VT gate and the persist
                        # snapshot read base-apk-inputs/<pair>/.
                        mirror = (
                            root / "base-apk-inputs"
                            / f"base-input-{app}-{source}" / filename
                        )
                        mirror.parent.mkdir(parents=True, exist_ok=True)
                        mirror.write_bytes(data)
            for group, target in placements:
                if kind == KIND_APK_SOURCES:
                    # Provenance metadata, not a collected payload
                    # (legacy collect never listed it under apks).
                    continue
                if (group, target) not in collected_targets:
                    collected_targets.add((group, target))
                    collected[group].append(target)
            return targets

        def place_quarantined(entry) -> None:
            try:
                place_entry(*entry)
            except Exception as error:  # noqa: BLE001 - quarantine leg
                if pair is not None:
                    raise
                print(f"::warning::Collect entry {entry[0]} "
                      f"quarantined ({error}); its leg will be "
                      "excluded downstream.")
                collect_failures.append(entry[0])

        # apk-sources metadata first: provenance for the release notes.
        if "apks" in wanted:
            for entry in entries:
                if entry[3] == KIND_APK_SOURCES:
                    place_quarantined(entry)
        apk_asset_sources: dict[str, str] = {}
        apk_owner = (
            _apk_owners(root / dirs["apks"], apk_asset_sources)
            if "apks" in wanted
            else {}
        )

        # Build-status records second, before any APK is attributed: the
        # provenance metadata CANNOT attribute final APKs (apk-sources.json
        # records the BASE apk's file name, never the signed output's), so
        # record_build_status.py writes the output names into the status
        # payload itself (`apk=` lines / `output_apks`).  Run #11 shipped a
        # published release whose summary still said "Successful: 0,
        # Failed: 1 - UNKNOWN" because every APK landed in unattributed/.
        if "apks" in wanted:
            # Status reports already restored by the leg-status
            # artifact handoff attribute outputs even when this
            # collect does not itself fetch build-results.
            _owners_from_status_dir(
                root / dirs["build-results"], apk_owner, apk_asset_sources
            )
        if "apks" in wanted and "build-results" in wanted:
            for entry in entries:
                if entry[3] != KIND_BUILD_STATUS:
                    continue
                _asset, app, source, _kind, filename, _data = entry
                place_quarantined(entry)
                target = root / dirs["build-results"] / filename
                for output_name in _recorded_output_apks(target):
                    # Registers both the recorded local name and the
                    # GitHub-sanitized asset form (spaces -> dots); a
                    # distinct recorded name sanitizing to an asset name
                    # already claimed raises instead of overwriting.
                    _register_apk_owner(
                        apk_owner, apk_asset_sources, output_name,
                        (app, source),
                    )

        for entry in entries:
            place_quarantined(entry)

        # Plain-named payload assets (the patched APKs).  Transfer
        # assets -- including the unbundled base APK -- were handled
        # above and never land in the apks group.
        if "apks" in wanted:
            for name in names:
                if not name.endswith(".apk"):
                    continue
                if parse_transfer_asset_name(name) is not None:
                    continue
                owner = apk_owner.get(name)
                if owner is None:
                    # Unknown APK asset (should not happen): keep it
                    # visible rather than dropping it silently.
                    target = root / dirs["apks"] / "unattributed" / name
                else:
                    app, source = owner
                    target = root / dirs["apks"] / f"apk-{app}-{source}" / name
                try:
                    download_asset(tag, repository, name, target)
                except Exception as error:  # noqa: BLE001 - exclude leg
                    if pair is not None:
                        raise
                    print(f"::warning::APK {name} could not be "
                          f"collected ({error}); its leg will be "
                          "excluded downstream.")
                    collect_failures.append(name)
                    continue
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
        name
        for name, targets in expected.items()
        if any(not target.is_file() for target in targets)
    )
    if missing:
        message = (
            f"Collect from draft release {tag} did not restore "
            f"{len(missing)} transfer asset(s): {', '.join(missing)}."
        )
        if pair is not None:
            raise RuntimeError(message)
        print(f"::warning::{message} Their legs will be excluded "
              "downstream; the rest proceeds.")
    unparsed = sorted(
        name for name in names
        if name.startswith(TRANSFER_PREFIX)
        and parse_transfer_asset_name(name) is None
    )
    if unparsed:
        message = (
            f"Draft release {tag} has transfer asset(s) whose names do not "
            "parse as ci-transfer-<kind>--<app>--<source>--<file>: "
            f"{', '.join(unparsed)}"
        )
        if pair is not None:
            raise RuntimeError(message)
        print(f"::warning::{message} Quarantined; affected legs "
              "will be excluded downstream.")
    if collect_failures:
        print(f"::warning::Collect quarantined "
              f"{len(set(collect_failures))} asset(s): "
              + ", ".join(sorted(set(collect_failures))))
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
        except (OSError, json.JSONDecodeError) as error:
            print(
                f"draft_release: unreadable build status {status_path}: {error}; "
                "attributing no output APKs",
                file=sys.stderr,
            )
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


def _owners_from_status_dir(
    status_dir: Path,
    owners: dict[str, tuple[str, str]],
    asset_sources: dict[str, str],
) -> None:
    """Attribute outputs from build-status reports already on disk.

    The hybrid handoff (item C) delivers per-leg build-status via
    leg-status artifacts into build-results/ BEFORE draft collect
    runs, so attribution must not depend on build-results being in
    collect's --only list: recovery run 48714391838 omitted it from
    both tail collects, every APK landed in all-apks/unattributed/,
    and the VirusTotal gate could not name (hence could not prune)
    any pair's files.  Report JSON carries app_name/source/
    output_apks, which is all attribution needs.
    """
    if not status_dir.is_dir():
        return
    for path in sorted(status_dir.glob("*.json")):
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(payload, dict):
            continue
        app = str(payload.get("app_name") or "").strip()
        source = str(payload.get("source") or "").strip()
        if not app or not source:
            continue
        for output_name in _recorded_output_apks(path):
            _register_apk_owner(
                owners, asset_sources, output_name, (app, source)
            )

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


def final_apk_pair(name: str) -> tuple[str, str] | None:
    """(app, source) from a final APK file name, or None.

    Final APK names are "{app}-{arch}-{source}-v{version}.apk";
    this mirrors virustotal_gate.FINAL_APK_RE, duplicated here
    because draft_release must stay importable as a plain script
    without the scripts package on sys.path.
    """
    match = re.match(
        r"^(?P<app>.+?)-(?P<arch>universal|arm64-v8a|"
        r"armeabi-v7a|x86_64|x86)-(?P<source>.+?)-v.+\.apk$",
        name,
        re.IGNORECASE,
    )
    if not match:
        return None
    return (match.group("app"), match.group("source"))


def derive_expected_pairs(
    asset_names: list[str] | set[str],
    root: Path,
) -> list[tuple[str, str]]:
    """(app, source) pairs a draft's own records prove were attempted.

    Resume-from-draft has no prepare-matrix job, so EXPECTED_MATRIX
    is unset and the VirusTotal gate's fail-closed matrix union --
    the mechanism that evaluates a pair whose build report is
    missing or corrupt -- used to be inactive on exactly the path
    where reports are most likely to be missing (PDCA P-08, run
    49468821823 published with that warning).  The expected set is
    therefore reconstructed from evidence the draft itself carries,
    unioned so no single missing record drops a pair:

    * transfer asset names (bundles and legacy per-file assets),
      which encode the pair exactly;
    * collected build reports and download records;
    * collected base-input manifests;
    * apk-sources provenance in the artifact tree.

    The result only ever WIDENS the gated set: a pair named here
    with an APK in the artifact tree is evaluated by the gate even
    when its build report never arrived, and a pair with no APK is
    inert.  An empty result means the draft carries no pair
    evidence at all; callers must fail closed rather than publish
    with the union inactive.
    """
    pairs: set[tuple[str, str]] = set()
    for name in asset_names:
        parsed = parse_transfer_asset_name(name)
        if parsed is not None and parsed[1] and parsed[2]:
            pairs.add((parsed[1], parsed[2]))
        elif name.endswith(".apk"):
            # A stripped draft's plain APK assets are its only
            # remaining pair evidence (the transfer assets are
            # gone).
            pair = final_apk_pair(name)
            if pair is not None:
                pairs.add(pair)

    def add_payload_pair(payload: object, source_key: str = "source") -> None:
        if not isinstance(payload, dict):
            return
        app = str(payload.get("app_name") or "").strip()
        source = str(payload.get(source_key) or "").strip()
        if app and source:
            pairs.add((app, source))

    build_results = root / "build-results"
    if build_results.is_dir():
        for path in sorted(build_results.glob("*.json")):
            try:
                add_payload_pair(json.loads(path.read_text(encoding="utf-8")))
            except (OSError, json.JSONDecodeError):
                continue
    download_results = root / "download-results"
    if download_results.is_dir():
        for path in sorted(download_results.rglob("*.txt")):
            fields: dict[str, str] = {}
            try:
                lines = path.read_text(
                    encoding="utf-8", errors="replace"
                ).splitlines()
            except OSError:
                continue
            for line in lines:
                if line.startswith("traceback_or_error_tail"):
                    break
                key, sep, value = line.partition("=")
                if sep and key in ("app", "source"):
                    fields[key] = value.strip()
            if fields.get("app") and fields.get("source"):
                pairs.add((fields["app"], fields["source"]))
    for manifest_root in (root / "base-apk-inputs", root / "base-manifest-artifacts"):
        if manifest_root.is_dir():
            for path in sorted(manifest_root.rglob("manifest.json")):
                try:
                    add_payload_pair(
                        json.loads(path.read_text(encoding="utf-8"))
                    )
                except (OSError, json.JSONDecodeError):
                    continue
    all_apks = root / "all-apks"
    if all_apks.is_dir():
        for path in sorted(all_apks.rglob("apk-sources.json")):
            try:
                payload = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            if isinstance(payload, list):
                for item in payload:
                    add_payload_pair(item, source_key="patch_source")
    return sorted(pairs)


def is_removable_transfer_asset(name: str) -> bool:
    """One definition of "transfer asset" for BOTH sides (HQ-M-31).

    The remover used to delete only names that PARSE as
    ci-transfer-<kind>--<app>--<source>--<file>, while the publish
    verifier flagged every name merely starting with the prefix — an
    unparseable ci-transfer-* name was therefore left in place by
    the remover (which still reported success) and then blocked
    publishing forever.  Now: parseable names are transfer assets,
    and so is any other prefix-carrying name EXCEPT a plain ``.apk``
    payload — a legitimate APK whose file name happens to start with
    the prefix is a payload asset, not a transfer asset (HQ-L-22).
    """
    if is_transfer_asset(name):
        return True
    return name.startswith(TRANSFER_PREFIX) and not name.endswith(".apk")


def remove_transfer_assets(tag: str, repository: str) -> list[str]:
    """Delete every transfer-only asset from the release; return removed names.

    The deletion goes through the paced bulk path (W2-40): at full
    scale this is ~700 calls, the largest single mutation burst of
    the publish flow.
    """
    names = [
        name for name in list_asset_names(tag, repository)
        if is_removable_transfer_asset(name)
    ]
    return delete_assets(tag, repository, names)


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
# PREMISE, NOW COMPUTED (AO-SCR-07 / HQ-L-19): the premise "no run
# can still be in flight after 24h" used to be asserted in prose
# only.  WORST_CASE_RUN_DURATION below is the bound it rests on:
# the longest dependency chain in build.yml, summed from the jobs'
# own timeout-minutes values (prepare-release-tag 10 + prepare-
# matrix 10 + download-tools 60 + build-apps 60 + upload-build-
# outputs 30 + create-release 300 + persist
# 120 ≈ 590 min ≈ 9.9 h), plus a generous queueing allowance.
# MIN_STALE_DRAFT_AGE must stay strictly above it; a unit test
# enforces the inequality, so growing a job timeout past the bound
# fails the suite instead of silently invalidating the sweep.
WORST_CASE_RUN_DURATION = timedelta(hours=12)
MIN_STALE_DRAFT_AGE = timedelta(hours=24)
assert MIN_STALE_DRAFT_AGE > WORST_CASE_RUN_DURATION, (
    "stale-draft sweep premise broken: MIN_STALE_DRAFT_AGE must "
    "exceed the worst-case run duration (HQ-L-19)"
)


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
    """Delete a release object by tag, including its git tag ref.

    ``--cleanup-tag`` IS passed (HQ-M-36): the sweep used to leave
    the tag ref behind, so a later run generating the same
    minute-granular tag could silently re-bind to the OLD commit —
    and nothing anywhere verified the binding (HQ-H-30).  Deleting
    the ref with the release removes the stale binding at the
    source.  (This reverses the earlier deliberate choice; the
    re-binding hazard it created is the reason.)
    """
    _invalidate_release_cache(tag, repository, draft_proof=True)
    _RELEASE_ID_CACHE.pop((repository, tag), None)
    run(
        [
            "gh", "release", "delete", tag,
            "--repo", repository,
            "--yes",
            "--cleanup-tag",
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


def has_awaiting_publish_marker(text: str) -> bool:
    """True when a draft body carries the held-for-manual-publish stamp."""
    return any(
        line.strip().startswith(AWAITING_PUBLISH_MARKER)
        for line in (text or "").splitlines()
    )


def mark_awaiting_manual_publish(tag: str, repository: str) -> None:
    """Stamp a draft as held for manual publishing (HQ-C-09).

    Appends the marker line to the draft body (idempotently); the
    stale-draft sweep exempts marked drafts, so a draft awaiting a
    human's publish decision is not destroyed after 24h.
    """
    body = _draft_body(tag, repository)
    if has_awaiting_publish_marker(body):
        return
    stamped = (body.rstrip() + f"\n\n{AWAITING_PUBLISH_MARKER} yes\n").strip() + "\n"
    _invalidate_release_cache(tag, repository)
    run(
        [
            "gh", "release", "edit", tag,
            "--repo", repository,
            "--notes", stamped,
        ]
    )


def is_stale_run_draft(
    release: dict, current_tag: str, *, now: datetime | None = None
) -> bool:
    """True only for another run's leftover transfer draft."""
    tag = str(release.get("tagName") or "")
    if tag == current_tag:
        return False
    if not release.get("isDraft"):
        return False
    if has_awaiting_publish_marker(str(release.get("body") or "")):
        # Held for manual publish (HQ-C-09): the sweep must never
        # destroy a draft a human is about to publish by hand.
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
    summary: dict = {
        "deleted": [], "failed": [], "footprints": {},
        "awaiting_publish": [],
    }
    reclaimed_bytes = 0
    for release in list_releases(repository):
        if not is_stale_run_draft(release, current_tag, now=now):
            continue
        tag = str(release.get("tagName") or "")
        # HQ-C-09: `gh release list` carries no body, so the
        # awaiting-publish exemption needs the body read back for
        # each deletion candidate.  An unreadable body keeps the
        # draft (fail-safe): housekeeping must never delete a draft
        # it could not check for the marker.
        try:
            body = _draft_body(tag, repository)
        except Exception as exc:  # noqa: BLE001 - housekeeping
            print(
                f"::warning::Could not read the body of stale-draft "
                f"candidate {tag} to check for the manual-publish "
                f"marker; keeping it: {exc}"
            )
            continue
        if has_awaiting_publish_marker(body):
            print(
                f"Keeping draft {tag}: held for manual publishing."
            )
            summary["awaiting_publish"].append(tag)
            continue
        # W2-26: account for what the sweep reclaims.  The footprint
        # lookup is best-effort — accounting must never turn
        # housekeeping into a failure.
        try:
            sizes = _paginated_asset_sizes(tag, repository)
            footprint = {
                "assets": len(sizes),
                "bytes": sum(size for _, size in sizes),
            }
        except Exception as exc:  # noqa: BLE001 - housekeeping
            print(f"::warning::Could not measure stale draft {tag}: {exc}")
            footprint = None
        try:
            delete_release(tag, repository)
        except Exception as exc:  # noqa: BLE001 - housekeeping
            print(f"::warning::Could not delete stale draft {tag}: {exc}")
            summary["failed"].append(tag)
            continue
        if footprint is not None:
            summary["footprints"][tag] = footprint
            reclaimed_bytes += footprint["bytes"]
            print(
                f"Deleted stale run draft: {tag} "
                f"({footprint['assets']} asset(s), "
                f"{footprint['bytes']} byte(s) reclaimed)"
            )
        else:
            print(f"Deleted stale run draft: {tag}")
        summary["deleted"].append(tag)
    summary["reclaimed_bytes"] = reclaimed_bytes
    return summary


def _draft_target_commitish(tag: str, repository: str) -> str:
    """The commit the draft's tag is bound to, read back from GitHub.

    Resolved by numeric id: the by-tag endpoint 404s for drafts.
    """
    result = run_readonly(
        [
            "gh", "api",
            f"repos/{repository}/releases/{_release_id(tag, repository)}",
            "--jq", ".target_commitish // \"\"",
        ],
    )
    if result.returncode != 0:
        raise ReleaseInfoError(
            f"Could not read targetCommitish of release {tag} in "
            f"{repository}: {(result.stderr or '').strip()}"
        )
    return (result.stdout or "").strip()


def bound_target_commitish(tag: str, repository: str) -> str:
    """The commit SHA this draft's tag is bound to, or raise.

    Resume-from-draft cannot compare the draft against the
    current run's GITHUB_SHA -- the draft belongs to the original
    run -- and used to publish with no targetCommitish
    verification at all (PDCA P-08).  What can and must be proven
    is that the draft is bound to a specific commit: workflow
    drafts are created with ``--target $GITHUB_SHA``, so a full
    hex SHA is the bound form.  An empty value or a branch name
    means the tag floats to whatever that branch points at when
    published, which is not the tree the APKs were built from;
    publishing such a draft is refused, naming the cause.  The
    returned SHA is passed as ``expected_target`` so
    publish_draft re-reads and compares it at publish time.
    """
    actual = _draft_target_commitish(tag, repository)
    if not re.fullmatch(r"[0-9a-fA-F]{40}", actual or ""):
        raise RuntimeError(
            f"Draft release {tag} is not bound to a commit "
            f"(targetCommitish is {actual or '<empty>'!r}, not a "
            "full commit SHA), so publishing it would point the "
            "tag at a tree the APKs were not proven to be built "
            "from. Refusing to publish; rebuild in a normal run "
            "instead of resuming this draft."
        )
    return actual


def verify_publish_preconditions(
    tag: str,
    repository: str,
    *,
    acknowledged: bool,
    expected_target: str | None = None,
) -> None:
    """The shared manual-publish gate (HQ-C-09 / FC-M-06 / HQ-H-30).

    Until now the acknowledgement existed ONLY in the CLI publish
    subcommand, while the workflow path called publish_draft
    directly and bypassed it entirely — the gate guarded the path
    nobody uses and not the path everybody uses.  The checks now
    live here, publish_draft itself calls them, and the CLI calls
    the same function, so every publish path passes the same gate:

    1. the caller must explicitly acknowledge that publishing is a
       deliberate, gate-bearing action (``acknowledged``);
    2. the release must exist and still be a draft;
    3. when an expected commit is known (``expected_target``, or
       GITHUB_SHA in the environment), the draft's targetCommitish
       — read back from GitHub, never trusted from creation time —
       must equal it (HQ-H-30).
    """
    if not acknowledged:
        raise RuntimeError(
            f"Refusing to publish release {tag}: publishing requires "
            "an explicit acknowledgement. The CLI publish subcommand "
            "passes it via --i-understand-gates-are-skipped; "
            "programmatic callers must pass acknowledged=True after "
            "running their gates (e.g. verify_ready_to_publish)."
        )
    info = release_info(tag, repository, fresh=True)
    if info is None:
        raise RuntimeError(
            f"Release {tag} does not exist in {repository}; "
            "refusing to publish a missing release."
        )
    if not info.get("isDraft"):
        raise RuntimeError(
            f"Release {tag} is already published; refusing to "
            "publish it again."
        )
    expected = (
        expected_target
        if expected_target is not None
        else os.getenv("GITHUB_SHA", "").strip()
    )
    if expected:
        actual = _draft_target_commitish(tag, repository)
        if actual != expected:
            raise RuntimeError(
                f"Draft release {tag} is bound to commit "
                f"{actual or '<none>'}, not to the expected commit "
                f"{expected}; refusing to publish a release whose "
                "tag points at the wrong tree (HQ-H-30)."
            )
    else:
        print(
            "::warning::No expected commit known (GITHUB_SHA unset); "
            f"publishing {tag} without targetCommitish verification."
        )


def _verify_published_release(
    tag: str,
    repository: str,
    *,
    expected_asset_names: set[str] | None = None,
    expected_digests: dict[str, str] | None = None,
) -> None:
    """Re-read a just-published release and prove it (HQ #10).

    Exit code 0 from the edit call used to be the whole proof:
    ``published=true`` was written without ever re-reading
    ``isDraft``, the asset set, or any digest.  Now the release
    must re-read as explicitly not-a-draft; when the caller
    supplies the verified pre-publish asset set and digests, the
    published release must carry exactly that set with exactly
    those stored digests.  Any gap raises — the caller must not
    record the release as successfully published.
    """
    info = release_info(tag, repository, fresh=True)
    if info is None or info.get("isDraft") is not False:
        raise RuntimeError(
            f"Release {tag} did not re-read as published "
            f"(isDraft={None if info is None else info.get('isDraft')!r}); "
            "refusing to record it as published."
        )
    if expected_asset_names is not None:
        names = set(list_asset_names(tag, repository, fresh=True))
        if names != set(expected_asset_names):
            raise RuntimeError(
                f"Published release {tag} carries asset(s) "
                f"{sorted(names)} but the verified pre-publish set "
                f"was {sorted(expected_asset_names)}; refusing to "
                "record it as a verified publication."
            )
    if expected_digests:
        records = dict(list_asset_records(tag, repository, fresh=True))
        mismatched = sorted(
            name
            for name, digest in expected_digests.items()
            if records.get(name) != digest
        )
        if mismatched:
            raise RuntimeError(
                f"Published release {tag} asset digest(s) do not "
                f"match the verified bytes: {', '.join(mismatched)}; "
                "refusing to record it as a verified publication."
            )


def publish_draft(
    tag: str,
    repository: str,
    *,
    title: str,
    notes_file: Path,
    acknowledged: bool = False,
    expected_target: str | None = None,
    expected_asset_names: set[str] | None = None,
    expected_digests: dict[str, str] | None = None,
) -> None:
    """Publish a draft, through the shared gate, with retry (HQ-M-39).

    The publish call used to be a single attempt whose result could
    be ambiguous: if the server applied the edit but the response
    was lost, the job failed and everything depending on publish
    success (persist, issue closing) never ran.  Now every attempt
    re-reads the release: if it is no longer a draft, the publish
    DID land; otherwise the call is retried, bounded.

    Success additionally requires the post-publish re-read
    (``_verify_published_release``, emergency HQ 2026-12-11 #10):
    ``isDraft`` explicitly false and, when supplied, exactly the
    expected asset set and stored digests.  A release that is
    public but does not match the verified set raises instead of
    returning success.
    """
    verify_publish_preconditions(
        tag, repository,
        acknowledged=acknowledged, expected_target=expected_target,
    )
    # C-2: do not spend the publish attempt into a known-exhausted
    # quota; wait for the reset first (bounded by the write budget).
    wait_for_rate_quota()
    last_error: Exception | None = None
    # C-2: rate-limited edit calls wait out the reset within the
    # write budget; other failures keep the bounded 3 attempts.
    deadline = time.monotonic() + write_budget_seconds()
    attempt = 0
    while True:
        attempt += 1
        edit_error: subprocess.CalledProcessError | None = None
        try:
            run(
                [
                    "gh", "release", "edit", tag,
                    "--repo", repository,
                    "--title", title,
                    "--notes-file", str(notes_file),
                    "--draft=false",
                ]
            )
        except subprocess.CalledProcessError as exc:
            edit_error = exc
            last_error = exc
        _invalidate_release_cache(tag, repository, draft_proof=True)
        try:
            info = release_info(tag, repository, fresh=True)
        except ReleaseInfoError as exc:
            info = None
            last_error = exc
        if info is not None and info.get("isDraft") is False:
            if edit_error is not None:
                # The edit landed server-side; only the response
                # was lost (HQ-M-39).
                print(
                    f"Publish of {tag} confirmed on re-read after a "
                    "failed edit call; treating as published."
                )
            try:
                _verify_published_release(
                    tag, repository,
                    expected_asset_names=expected_asset_names,
                    expected_digests=expected_digests,
                )
            except Exception as verify_error:  # noqa: BLE001
                # A-4: the release is public (isDraft re-read false)
                # but unverified.  Raise the distinct type so the
                # caller records published=true + unverified and the
                # resume path can re-verify, instead of the old
                # behaviour where this exception lost published=true
                # and stranded state persistence.
                raise PublishedUnverifiedError(
                    f"Release {tag} is published but post-publish "
                    f"verification failed: {verify_error}. The "
                    "release is public and unverified; re-run "
                    "finalization (resume) to re-verify it."
                ) from verify_error
            return
        if edit_error is None:
            last_error = RuntimeError(
                f"edit call succeeded but release {tag} still "
                "re-reads as a draft"
            )
        detail = ""
        if edit_error is not None:
            detail = (edit_error.stderr or edit_error.stdout or "")
        if _is_rate_limit_detail(detail):
            remaining = deadline - time.monotonic()
            delay = _rate_limit_delay(attempt, detail)
            if remaining > 0 and delay < remaining:
                print(
                    f"Publish of {tag} rate-limited; waiting "
                    f"{delay:.0f}s within the write budget (C-2)."
                )
                time.sleep(delay)
                continue
            break
        if attempt < 3:
            time.sleep(min(30.0, 2.0 ** attempt) + random.uniform(0, 1))
            continue
        break
    raise RuntimeError(
        f"Failed to publish release {tag} after {attempt} attempts: {last_error}"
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

    sub.add_parser(
        "assert-draft",
        help="Fail unless the run's release is still a draft "
        "(re-run-after-publish guard)",
    )

    upload = sub.add_parser("upload", help="Upload files as release assets")
    upload.add_argument("paths", nargs="*")
    upload.add_argument(
        "--glob", action="append", default=[],
        help="Glob of files to upload (repeatable; expanded here so "
        "unmatched patterns are skipped, but at least one file must "
        "match across all patterns)",
    )
    upload.add_argument("--kind", default="")
    upload.add_argument("--app", default="")
    upload.add_argument("--source", default="")

    upload_bundle = sub.add_parser(
        "upload-bundle",
        help="Upload small per-leg payloads as ONE aggregated bundle asset",
    )
    upload_bundle.add_argument(
        "--bundle", required=True, choices=sorted(TRANSFER_BUNDLES),
        help="Bundle file name (see TRANSFER_BUNDLES)",
    )
    upload_bundle.add_argument("--app", required=True)
    upload_bundle.add_argument("--source", required=True)
    upload_bundle.add_argument(
        "--entry", action="append", default=[],
        help="kind=path payload entry (repeatable)",
    )
    upload_bundle.add_argument(
        "--entry-glob", action="append", default=[],
        help="kind=glob payload entries; must match at least one file",
    )
    upload_bundle.add_argument(
        "--optional-entry-glob", action="append", default=[],
        help="kind=glob payload entries; may match nothing",
    )
    upload_bundle.add_argument(
        "--optional-entry", action="append", default=[],
        help="kind=path payload entry included only when the file "
        "exists (e.g. apk-sources on a successful download leg)",
    )
    upload_bundle.add_argument(
        "--asset-glob", action="append", default=[],
        help="kind=glob unbundled assets uploaded in the SAME gh "
        "invocation as the bundle (e.g. the base APK); may match "
        "nothing unless --asset-glob-required is given",
    )
    upload_bundle.add_argument(
        "--asset-glob-required", action="store_true",
        help="Fail when --asset-glob matches no file (the producer "
        "knows the payload must exist, e.g. a successful download)",
    )
    upload_bundle.add_argument(
        "--plain-asset-glob", action="append", default=[],
        help="Glob of unbundled assets uploaded under their plain "
        "file name in the SAME gh invocation as the bundle (e.g. "
        "the patched APK); may match nothing unless "
        "--plain-asset-glob-required is given",
    )
    upload_bundle.add_argument(
        "--plain-asset-glob-required", action="store_true",
        help="Fail when --plain-asset-glob matches no file (the "
        "producer knows the payload must exist, e.g. a successful "
        "build leg's patched APK)",
    )
    upload_bundle.add_argument(
        "--bundle-out", default="",
        help="Also write an exact copy of the uploaded bundle to "
        "this path (leg-meta workflow artifact hand-over)",
    )
    upload_bundle.add_argument(
        "--exclude-glob", action="append", default=[],
        help="File-name glob excluded from entry-glob matches "
        "(e.g. the unbundled base APK archive suffixes)",
    )

    collect = sub.add_parser("collect", help="Download assets into the legacy layout")
    collect.add_argument("--root", default=".")
    collect.add_argument(
        "--only", default="",
        help="Comma-separated groups to fetch (default: all): " + ",".join(GROUPS),
    )
    collect.add_argument("--layout", default="build", choices=sorted(LAYOUTS))
    collect.add_argument(
        "--app", default="",
        help="Only restore this app's transfer assets (requires --source)",
    )
    collect.add_argument(
        "--source", default="",
        help="Only restore this source's transfer assets (requires --app)",
    )
    collect.add_argument(
        "--skip-leg-meta-bundles", action="store_true",
        help="Caller restored leg-meta payloads from same-run "
        "workflow artifacts; do not download those bundles again",
    )

    cleanup = sub.add_parser("remove-transfer-assets", help="Delete transfer-only assets")

    sweep = sub.add_parser(
        "cleanup-stale",
        help="Delete previous runs' leftover transfer drafts (never fatal)",
    )

    sub.add_parser(
        "mark-awaiting-publish",
        help="Stamp the draft as held for manual publishing "
        "(exempts it from the stale-draft sweep)",
    )

    download = sub.add_parser(
        "download-asset",
        help="Download one named asset by numeric id (draft-safe)",
    )
    download.add_argument("name", help="Exact asset name")
    download.add_argument(
        "--dest", default="",
        help="Destination path (default: ./<name>)",
    )
    download.add_argument(
        "--optional", action="store_true",
        help="Absent asset is a ::warning:: and exit 0; a present "
        "asset whose download fails still exits non-zero",
    )

    publish = sub.add_parser("publish", help="Publish the draft release")
    publish.add_argument("--title", required=True)
    publish.add_argument("--notes-file", required=True)
    # A7-09: publishing bypasses every gate (integrity cross-check,
    # VirusTotal gate) that the workflow enforces before publishing.
    # The flag is required so a manual invocation cannot publish an
    # unverified draft by habit or typo; the operator must state
    # explicitly that the gates are being skipped.
    publish.add_argument(
        "--i-understand-gates-are-skipped",
        action="store_true",
        help="Required: acknowledge this publish skips all release gates",
    )

    args = parser.parse_args(argv)
    tag, repository = _env_tag_repository()

    if args.command == "assert-draft":
        assert_draft_release(tag, repository)
        print(f"Draft release confirmed: {tag}")
    elif args.command == "ensure":
        title = args.title or f"Morphe AutoBuilds {tag}"
        info = ensure_draft(
            tag, repository, title=title,
            run_owner=os.getenv("GITHUB_RUN_ID", "").strip(),
        )
        # Hand the numeric id to downstream jobs (job outputs ->
        # MORPHE_DRAFT_RELEASE_ID) so no leg re-resolves the draft
        # through the by-tag probe + releases list.
        release_id = str(info.get("id") or "").strip()
        if not release_id.isdigit():
            # The just-created draft can lag the releases list by
            # seconds (run 48782702844: created 12:31:37Z, still
            # unlisted at 12:31:47Z, whole run died).  Retry the
            # id resolution with backoff instead of failing.
            for attempt in range(1, CREATE_ATTEMPTS + 1):
                try:
                    release_id = _release_id(tag, repository)
                    break
                except ReleaseInfoError:
                    if attempt >= CREATE_ATTEMPTS:
                        raise
                    time.sleep(min(30.0, 2.0 ** attempt))
        print(f"Draft release ready: {tag} (id {release_id})")
        github_output = os.getenv("GITHUB_OUTPUT", "").strip()
        if github_output:
            with open(github_output, "a", encoding="utf-8") as handle:
                handle.write(f"draft_release_id={release_id}\n")
    elif args.command == "upload":
        # RC5-01: reject leading-dash basenames before uploading
        # anything.  The workflow feeds this command shell globs
        # (``upload *.apk``), and a workspace file named like
        # ``--kind=build-status.apk`` would otherwise be consumed by
        # argparse as an OPTION -- silently re-attributing another
        # file's upload or corrupting its transfer name -- while a
        # ``-x.apk`` aborts the whole leg with an opaque argparse
        # error.  Call sites pass ``--`` before the glob so such a
        # name arrives here as a path; fail the leg explicitly,
        # naming the file, and upload nothing.
        if args.glob:
            globbed = sorted({
                match
                for pattern in args.glob
                for match in glob_module.glob(pattern)
                if Path(match).is_file()
            })
            if not globbed:
                parser.error(
                    "upload --glob matched no files: "
                    + ", ".join(args.glob)
                )
            args.paths = list(args.paths) + globbed
        if not args.paths:
            parser.error("upload needs at least one path or --glob match")
        for raw in args.paths:
            if Path(raw).name.startswith("-"):
                parser.error(
                    "refusing to upload a file whose name starts "
                    f"with '-': {Path(raw).name!r}"
                )
        # HQ-M-33: one file's failure must not abort the step's
        # remaining uploads — the old loop exited on the first
        # exception, so a base-input failure also lost the
        # base-manifest / apk-sources uploads and their attribution
        # metadata.  Every file is attempted; failures are reported
        # together and fail the step at the end.
        # One gh invocation for the whole set; only a batch
        # failure falls back to per-file uploads, which preserves
        # HQ-M-33 (one file's failure must not lose the rest) and
        # names the failing file.
        batch_items = [
            (
                Path(raw),
                transfer_asset_name(args.kind, args.app, args.source, Path(raw).name)
                if args.kind else Path(raw).name,
            )
            for raw in args.paths
        ]
        if len(batch_items) > 1:
            try:
                upload_assets(tag, repository, batch_items)
            except Exception as exc:  # noqa: BLE001 - fallback below
                print(
                    f"::warning::Batch upload failed ({exc}); "
                    "retrying per file."
                )
            else:
                for _path, asset_name in batch_items:
                    print(f"Uploaded asset: {asset_name}")
                return 0
        upload_failures: list[str] = []
        for raw in args.paths:
            path = Path(raw)
            asset_name = (
                transfer_asset_name(args.kind, args.app, args.source, path.name)
                if args.kind
                else path.name
            )
            try:
                upload_asset(tag, repository, path, asset_name=asset_name)
            except Exception as exc:  # noqa: BLE001 - aggregated below
                upload_failures.append(f"{asset_name}: {exc}")
                print(f"::error::Failed to upload {asset_name}: {exc}")
                continue
            print(f"Uploaded asset: {asset_name}")
        if upload_failures:
            print(
                "::error::"
                f"{len(upload_failures)} upload(s) failed: "
                + "; ".join(upload_failures)
            )
            return 1
    elif args.command == "upload-bundle":
        try:
            entries = _expand_entry_specs(
                args.entry, args.entry_glob, args.optional_entry_glob,
                args.exclude_glob,
            )
            for spec in args.optional_entry:
                kind, separator, raw_path = spec.partition("=")
                if not separator or kind not in KNOWN_TRANSFER_KINDS:
                    raise RuntimeError(
                        f"Bundle entry spec must be kind=path, got {spec!r}"
                    )
                if Path(raw_path).is_file():
                    entries.append((kind, Path(raw_path)))
            extra_assets = _expand_entry_specs(
                [], [], args.asset_glob, None
            )
            if args.asset_glob_required and not extra_assets:
                raise RuntimeError(
                    "upload-bundle --asset-glob matched no files but "
                    "--asset-glob-required was given: "
                    + ", ".join(args.asset_glob)
                )
            plain_assets = sorted(
                Path(match)
                for pattern in args.plain_asset_glob
                for match in glob_module.glob(pattern)
                if Path(match).is_file()
            )
            if args.plain_asset_glob_required and not plain_assets:
                raise RuntimeError(
                    "upload-bundle --plain-asset-glob matched no "
                    "files but --plain-asset-glob-required was "
                    "given: " + ", ".join(args.plain_asset_glob)
                )
            for _kind, entry_path in entries + extra_assets:
                if entry_path.name.startswith("-"):
                    parser.error(
                        "refusing to bundle a file whose name starts "
                        f"with '-': {entry_path.name!r}"
                    )
            for plain_path in plain_assets:
                if plain_path.name.startswith("-"):
                    parser.error(
                        "refusing to upload a plain asset whose "
                        f"name starts with '-': {plain_path.name!r}"
                    )
            asset_name = upload_transfer_bundle(
                tag, repository, args.app, args.source, args.bundle,
                entries, extra_assets=extra_assets,
                bundle_out=Path(args.bundle_out) if args.bundle_out else None,
                plain_assets=plain_assets,
            )
        except RuntimeError as exc:
            print(f"::error::Failed to upload bundle {args.bundle}: {exc}")
            return 1
        print(f"Uploaded bundle asset: {asset_name}")
    elif args.command == "collect":
        only = {item.strip() for item in args.only.split(",") if item.strip()} or None
        pair = None
        if args.app or args.source:
            if not (args.app and args.source):
                parser.error("collect --app and --source must be given together")
            pair = (args.app, args.source)
        collected = collect_assets(
            tag, repository, Path(args.root), only=only, layout=args.layout,
            pair=pair, skip_leg_meta_bundles=args.skip_leg_meta_bundles,
        )
        for kind, paths in collected.items():
            print(f"{kind}: {len(paths)} file(s)")
    elif args.command == "remove-transfer-assets":
        removed = remove_transfer_assets(tag, repository)
        print(f"Removed {len(removed)} transfer asset(s)")
    elif args.command == "cleanup-stale":
        # Housekeeping must never fail a build (the workflow step is
        # continue-on-error), but its failures must be VISIBLE
        # (HQ-M-34): the old handler swallowed every exception —
        # including a permanently failing sweep — into a warning and
        # exit 0, so orphaned drafts piled up invisibly forever.
        # Failures now surface as ::error:: with a non-zero exit;
        # the workflow's continue-on-error keeps the build green.
        try:
            summary = cleanup_stale_drafts(tag, repository)
        except Exception as exc:  # noqa: BLE001 - reported below
            print(f"::error::Stale draft cleanup failed: {exc}")
            return 1
        print(
            "Stale draft cleanup: "
            f"{len(summary['deleted'])} deleted, "
            f"{len(summary['failed'])} failed, "
            f"{len(summary.get('awaiting_publish', []))} held for "
            "manual publishing"
        )
        if summary["failed"]:
            print(
                "::error::Stale draft cleanup could not delete: "
                + ", ".join(summary["failed"])
            )
            return 1
    elif args.command == "mark-awaiting-publish":
        mark_awaiting_manual_publish(tag, repository)
        print(f"Draft {tag} marked as held for manual publishing.")
    elif args.command == "download-asset":
        # HQ4 #15: single-asset fetch for workflow steps that need one
        # plain asset off the DRAFT (e.g. the final VT report for the
        # release notes).  By-tag `gh release download` 404s for
        # drafts; download_asset resolves the numeric asset id via
        # the releases list.  Absent vs fetch-failed are distinct
        # outcomes and must not collapse into one silent fallback.
        try:
            names = list_asset_names(tag, repository)
        except Exception as exc:  # noqa: BLE001 - reported, exit 1
            print(
                f"::error::Could not list assets of {tag} to fetch "
                f"{args.name}: {exc}"
            )
            return 1
        if args.name not in names:
            if args.optional:
                print(
                    f"::warning::Asset {args.name} is not on release "
                    f"{tag} (absent, not a fetch failure); continuing "
                    "without it."
                )
                return 0
            print(
                f"::error::Asset {args.name} is not on release {tag}."
            )
            return 1
        destination = Path(args.dest) if args.dest else Path(args.name)
        try:
            download_asset(tag, repository, args.name, destination)
        except Exception as exc:  # noqa: BLE001 - reported, exit 1
            print(
                f"::error::Asset {args.name} is on release {tag} but "
                f"downloading it failed: {exc}"
            )
            return 1
        print(f"Downloaded asset: {args.name} -> {destination}")
    elif args.command == "publish":
        if not args.i_understand_gates_are_skipped:
            parser.error(
                "publish skips the integrity and VirusTotal gates; "
                "re-run with --i-understand-gates-are-skipped to "
                "acknowledge that explicitly"
            )
        # HQ-C-09: the standalone CLI publish now runs the same
        # pre-publish steps as the workflow path instead of jumping
        # straight to the edit call: strip transfer assets, then
        # re-verify the draft at publish-gate strength (still a
        # draft, no transfer leftovers, no unexpected assets) with
        # the draft's own APK set as the keep set.
        removed = remove_transfer_assets(tag, repository)
        if removed:
            print(f"Removed {len(removed)} transfer asset(s)")
        incomplete = remove_incomplete_assets(tag, repository)
        if incomplete:
            print(
                f"Removed {len(incomplete)} incomplete (starter) "
                f"asset(s): {', '.join(incomplete)}"
            )
        repo_root = str(Path(__file__).resolve().parents[1])
        if repo_root not in sys.path:
            sys.path.insert(0, repo_root)
        from scripts.create_release import verify_ready_to_publish

        keep_names = {
            name
            for name in list_asset_names(tag, repository)
            if name.endswith(".apk")
        }
        verify_ready_to_publish(tag, repository, keep_names)
        publish_draft(
            tag, repository, title=args.title,
            notes_file=Path(args.notes_file), acknowledged=True,
        )
        print(f"Published release: {tag}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
