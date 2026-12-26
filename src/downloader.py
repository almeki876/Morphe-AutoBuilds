import inspect
import json
import logging
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from src import apk_cache, apk_identity, apk_validation, fdroid_resolver, provenance, providers, run_budget, utils
from src.downloads import normalize_download
from src.versioning import (
    VersionCandidate,
    configured_fallback_candidates,
    discovered_version_code,
    pinned_candidate,
)

APK_ARCHIVE_SUFFIXES = {".apk", ".apkm", ".apks", ".xapk"}


# --------------------------------------------------------------------------- #
# Download time budgets
#
# The provider chains in this module previously had no time discipline: a
# single platform could burn tens of minutes walking version candidates
# (link resolution plus a full multi-hundred-MB download per candidate,
# discarded only after the fact), and the non-browser fallback chain could
# hang indefinitely on a stalled tool. The resolution phase
# (play_version_resolver) already runs under per-attempt / total budgets;
# the download phase now applies the same discipline with the same
# defaults, tunable through the environment (``0`` disables a bound):
#
# * ``DOWNLOAD_PROVIDER_TIMEOUT`` (default 180s): one provider attempt.
#   For download_platform candidates this is a *progress* budget, ported
#   from the Google Play transfer policy in aurora_play: it bounds the
#   time before the first payload byte lands (link resolution) and the
#   time the transfer may stall with no payload progress, but a download
#   that keeps making progress is never abandoned for its size -- a flat
#   elapsed cap made >150MB APKs (viber, brave, line) undownloadable
#   below ~1.4MB/s sustained. The non-browser fallback chain keeps the
#   flat interpretation (its tools manage their own transfers).
# * ``DOWNLOAD_TOTAL_TIMEOUT`` (default 900s): the whole chain. It gates
#   *starting* further attempts; an in-flight attempt that is still
#   making progress may overrun it, exactly as on the Play path, with
#   the workflow job timeout as the outer safety net.
#
# Above both sits the run budget (``src/run_budget.py``,
# ``DOWNLOAD_RUN_TIMEOUT``, default 1200s): ONE deadline shared by
# every platform chain, the fallback chain, the direct-url path and
# the Play transfer in a single download run.  Each chain's effective
# budget is its own cap intersected with whatever run budget remains
# when the chain starts, so the per-platform budgets can no longer
# stack into a multiple of the job cap (C1-03 / C7-01).
#
# Attempts run on a daemon thread and are abandoned when their budget is
# exhausted (the same mechanism as play_version_resolver._call_with_timeout):
# a timed-out attempt cannot be killed, but the chain is never blocked past
# its budget, and the timeout is recorded in the returned reason so the
# failure stays diagnosable instead of surfacing as an Actions timeout.
# --------------------------------------------------------------------------- #
def _env_seconds(name: str, default: float) -> float:
    try:
        value = float(os.getenv(name, "").strip() or default)
    except ValueError:
        return default
    if value != value or value in (float("inf"), float("-inf")):
        return default
    return value if value >= 0 else default


def _attempt_timeout() -> float:
    return _env_seconds("DOWNLOAD_PROVIDER_TIMEOUT", 180.0)


def _chain_timeout() -> float:
    return _env_seconds("DOWNLOAD_TOTAL_TIMEOUT", 900.0)


def _call_with_timeout(fn, timeout: float, what: str):
    """Run ``fn`` on a daemon thread, abandoning it after ``timeout`` seconds.

    Mirrors ``play_version_resolver._call_with_timeout``. A timed-out call
    cannot be killed; it is abandoned so the caller is never blocked past
    the deadline. ``timeout <= 0`` disables the bound.
    """
    if timeout <= 0:
        return fn()

    box: dict = {}

    def runner() -> None:
        try:
            box["value"] = fn()
        except BaseException as error:  # re-raised in the caller's thread
            box["error"] = error

    thread = threading.Thread(
        target=runner, name=f"download-{what}", daemon=True
    )
    thread.start()
    thread.join(timeout)
    if thread.is_alive():
        raise TimeoutError(f"{what} timed out after {timeout:g}s")
    if "error" in box:
        raise box["error"]
    return box.get("value")


_PROGRESS_POLL_SECONDS = 0.5


def _progress_snapshot(root: Path) -> tuple[int, int, int]:
    """Cheap payload-progress fingerprint for one directory tree.

    Mirrors ``aurora_play._progress_snapshot``: file count, total size
    and newest mtime. Any change means bytes are still landing.
    """
    count = 0
    total_size = 0
    newest_mtime_ns = 0
    try:
        paths = root.rglob("*") if root.exists() else ()
        for path in paths:
            try:
                if not path.is_file():
                    continue
                stat_result = path.stat()
            except OSError:
                continue
            count += 1
            total_size += stat_result.st_size
            newest_mtime_ns = max(newest_mtime_ns, stat_result.st_mtime_ns)
    except OSError:
        pass
    return count, total_size, newest_mtime_ns


#: A download whose remaining payload, at its observed average rate,
#: would take longer than this multiple of the stall window is treated
#: as stalled even though bytes keep landing: a trickle that needs
#: hours for a payload the budget expects in minutes is the original
#: unbounded-hang failure mode wearing a progress disguise (RC-C/C3).
#:
#: HQ-H-04: this multiple is only the fallback when no run budget is
#: active.  With a run budget, the ETA limit is the budget itself:
#: a transfer that can finish within the remaining run budget must
#: not be killed by a 2x multiple of the much smaller per-attempt
#: stall window (that rule structurally killed ~250 MB APKs: at the
#: 180 s default window any sustained rate below ~0.7 MB/s projected
#: past 360 s and aborted within seconds, although the 900 s chain /
#: 1200 s run budgets would have allowed it to finish).
_ETA_LIMIT_MULTIPLE = 2.0

#: Minimum sustained throughput (bytes/s) for the ETA projection to
#: apply at all (HQ-H-04).  Above this floor a transfer is making
#: real progress and is judged against the remaining budget, not
#: against an ETA multiple; below it the classic stall/ETA guard
#: applies unchanged.
_ETA_MIN_THROUGHPUT_BPS = 32 * 1024


def _eta_limit_seconds(timeout: float) -> float:
    """How long the remaining payload may project to take.

    Derived from the remaining run budget when one is active (the
    transfer only has to finish before the budget does); otherwise
    the historical multiple of the stall window.
    """
    remaining = run_budget.run_remaining()
    if remaining is not None and remaining > 0:
        return remaining
    return _ETA_LIMIT_MULTIPLE * timeout


def _part_totals(root: Path) -> dict[Path, int]:
    """Expected total size per in-progress part file, from sidecars.

    ``download_resource`` records the negotiated total in the part
    file's resume sidecar. Only downloads flowing through that seam
    expose a total; opaque callables simply have no entry here and are
    governed by the classic idle-window rule alone.
    """
    totals: dict[Path, int] = {}
    try:
        metas = root.rglob("*.part.meta.json") if root.exists() else ()
        for meta in metas:
            recorded = _read_part_meta(meta)
            if not recorded:
                continue
            total = recorded.get("total_size")
            if isinstance(total, int) and total > 0:
                totals[Path(str(meta)[: -len(".meta.json")])] = total
    except OSError:
        pass
    return totals


def _call_with_progress_timeout(
    fn,
    timeout: float,
    what: str,
    progress_dir: Path | None = None,
):
    """Run ``fn`` on a daemon thread under a progress-aware budget.

    ``timeout`` bounds two windows: the time before payload progress is
    first observed (link resolution, request setup) and any later stall
    with no progress. While the payload keeps growing the call may run
    arbitrarily long. ``timeout <= 0`` disables the stall bound.
    Abandoned calls raise TimeoutError naming the exhausted window.

    Independently of the stall bound, the shared run budget
    (``src/run_budget.py``) is an absolute deadline (audit A-C3): the
    watcher polls :func:`run_budget.run_remaining` and aborts the call
    the moment the budget is exhausted, even if the transfer is still
    making progress. When the stall bound is disabled but a run budget
    is active, the remaining budget becomes the (generous) stall
    window so the budget poll still runs; only when both are disabled
    does the call run unbounded, which is the operator's explicit
    configuration, never a side effect of exhaustion.

    Growth alone is not proof of a healthy transfer (RC-C/C3): for
    downloads that expose their expected total (the download_resource
    resume sidecar), the observed average rate must also project to
    finishing the remaining payload within ``_ETA_LIMIT_MULTIPLE``
    stall windows, and churn in unrelated files counts for nothing --
    only the part file's own bytes enter the projection.
    """
    if timeout <= 0:
        remaining = run_budget.run_remaining()
        if remaining is None:
            return fn()
        if remaining <= 0:
            raise TimeoutError(
                f"{what} not started: download run budget exhausted"
            )
        timeout = remaining

    root = progress_dir if progress_dir is not None else Path(".")
    box: dict = {}

    def runner() -> None:
        try:
            box["value"] = fn()
        except BaseException as error:  # re-raised in the caller's thread
            box["error"] = error

    thread = threading.Thread(
        target=runner, name=f"download-{what}", daemon=True
    )
    # Baselines are captured BEFORE the thread starts: parts already on
    # disk at this point (e.g. a resume base from an earlier attempt)
    # are exempt from the rate projection -- their history predates
    # this call, so no fair rate exists for them. Capturing after the
    # start would race the download itself and exempt the very part
    # this call creates.
    snapshot = _progress_snapshot(root)
    known_parts = set(_part_totals(root))
    started_at = time.monotonic()
    thread.start()
    last_progress_at = started_at
    payload_started = snapshot[0] > 0 or snapshot[1] > 0
    # AO2-SRC-01: the ETA projection measures each part's rate from
    # its FIRST BYTE, not from the call start. Link resolution and
    # request setup before the first byte are not transfer time: a
    # healthy ~1 MB/s download with ~5 s first-byte latency was killed
    # at ~9 s because the pre-payload wait was counted as transfer
    # time. The clocks therefore start when the part itself appears
    # (its sidecar is written once headers are negotiated, before the
    # body streams): a part known for a full observation window with
    # zero bytes is a genuine zero rate and trips, while the
    # pre-part latency is never charged to the transfer.
    part_seen_at: dict[Path, float] = {}
    part_first_byte_at: dict[Path, float] = {}
    # Judge the rate early (a slow trickle's projected ETA only shrinks
    # as it progresses, so waiting longer would excuse it), but give
    # large production windows a meaningful observation period first.
    # HQ-H-04: the window used to be 5% of the stall timeout (9 s at
    # the 180 s default) -- far too short to judge a multi-hundred-MB
    # transfer whose rate is still ramping up.  Observe for at least
    # 10% of the window (capped at 30 s) before projecting an ETA.
    eta_min_observation = max(
        _PROGRESS_POLL_SECONDS, min(0.10 * timeout, 30.0)
    )
    while thread.is_alive():
        thread.join(_PROGRESS_POLL_SECONDS)
        if not thread.is_alive():
            break
        now = time.monotonic()
        # Audit A-C3: the run budget is an absolute deadline for
        # in-progress transfers too, not just a cap consulted when an
        # attempt starts (mirrors aurora_play._run_transfer).
        remaining = run_budget.run_remaining()
        if remaining is not None and remaining <= 0:
            raise TimeoutError(
                f"{what} aborted: download run budget exhausted"
            )
        current = _progress_snapshot(root)
        if current != snapshot:
            snapshot = current
            last_progress_at = now
            payload_started = True
        observed = now - started_at
        if observed >= eta_min_observation:
            for part, total in _part_totals(root).items():
                if part in known_parts:
                    continue
                try:
                    size = part.stat().st_size
                except OSError:
                    continue
                if size >= total:
                    continue
                first_seen_at = part_seen_at.setdefault(part, now)
                if size <= 0:
                    # No bytes yet, but the part (and its negotiated
                    # total) has existed for a full observation window:
                    # that is a genuine zero rate, not setup latency.
                    # Exempting it indefinitely would re-open the
                    # churn-masked stall the C3 projection exists to
                    # catch (unrelated tree churn defeats the classic
                    # snapshot window).
                    if now - first_seen_at >= eta_min_observation:
                        raise TimeoutError(
                            f"{what} is downloading too slowly to finish "
                            f"within the budget: 0/{total} bytes after "
                            f"{now - first_seen_at:.1f}s since the part "
                            f"appeared (projected remaining time "
                            f"exceeds {_ETA_LIMIT_MULTIPLE:g}x{timeout:g}s)"
                        )
                    continue
                first_byte_at = part_first_byte_at.get(part)
                if first_byte_at is None:
                    part_first_byte_at[part] = now
                    continue
                elapsed = now - first_byte_at
                if elapsed < eta_min_observation:
                    continue
                rate = size / elapsed
                eta_limit = _eta_limit_seconds(timeout)
                if rate < _ETA_MIN_THROUGHPUT_BPS:
                    # A genuine trickle keeps the stricter classic
                    # guard even when a generous run budget remains:
                    # the stall protection is not removed, only the
                    # miscalibrated killing of healthy large downloads.
                    eta_limit = min(eta_limit, _ETA_LIMIT_MULTIPLE * timeout)
                if (total - size) / rate > eta_limit:
                    raise TimeoutError(
                        f"{what} is downloading too slowly to finish "
                        f"within the budget: {size}/{total} bytes after "
                        f"{elapsed:.1f}s since the first byte "
                        f"(projected remaining time "
                        f"exceeds {eta_limit:g}s)"
                    )
        if now - last_progress_at >= timeout:
            if payload_started:
                raise TimeoutError(
                    f"{what} stalled with no download progress "
                    f"for {timeout:g}s"
                )
            raise TimeoutError(
                f"{what} produced no download payload for {timeout:g}s"
            )
    if "error" in box:
        raise box["error"]
    return box.get("value")


#: Minimum remaining chain budget required to start another attempt.
_MIN_ATTEMPT_SECONDS = 0.25


def _effective_attempt_timeout(chain_remaining: float | None) -> float:
    """Combine the per-attempt bound with the remaining chain budget.

    Audit A-C2: an exhausted budget (``chain_remaining <= 0``) must
    never flow into the ``timeout <= 0`` "disabled" sentinel of the
    call wrappers -- that inverted the bound, running the heaviest
    fallback paths completely unbounded exactly when the budget was
    spent. Exhaustion raises TimeoutError instead, which every caller
    already records as an ordinary attempt failure. A non-positive
    return value therefore only ever means the operator disabled the
    per-attempt cap while budget remains.
    """
    attempt = _attempt_timeout()
    if chain_remaining is None:
        # Callers without a chain context still answer to the run
        # budget: intersect with its remainder (and refuse outright
        # when it is spent).
        chain_remaining = run_budget.run_remaining()
        if chain_remaining is None:
            return attempt
    if chain_remaining <= 0:
        raise TimeoutError(
            "download budget exhausted; refusing to start another attempt"
        )
    if attempt <= 0:
        return chain_remaining
    return min(attempt, chain_remaining)


def _effective_chain_timeout() -> float:
    """Chain budget for a chain starting now, capped by the run budget.

    The configured per-chain cap (``DOWNLOAD_TOTAL_TIMEOUT``) restarts
    at every platform; intersecting it with the run budget's remainder
    is what turns N platform chains into one shared budget (C1-03).
    """
    chain = _chain_timeout()
    remaining = run_budget.run_remaining()
    if remaining is None:
        return chain
    # Audit A-C2: keep an exhausted remainder negative instead of
    # clamping it to 0.0 (the "no chain budget" value). The chain
    # loops treat any non-zero chain budget as active, so a negative
    # remainder makes them stop before the first attempt rather than
    # starting attempts with no budget at all.
    if chain <= 0:
        return remaining
    return min(chain, remaining)


def call_with_budget(fn, what: str):
    """Run one attempt under the attempt budget intersected with the run budget.

    Public seam for callers outside this module (scripts/download_apks.py
    drives its final fallback tools directly); the timeout is recorded
    by the caller like any other attempt failure.
    """
    return _call_with_timeout(
        fn,
        _effective_attempt_timeout(run_budget.run_remaining()),
        what,
    )


def _header_value(headers, name: str) -> str | None:
    """Read a header from a dict or CaseInsensitiveDict, tolerating case."""
    if not headers:
        return None
    for key in (name, name.lower(), name.title()):
        try:
            value = headers.get(key)
        except AttributeError:
            return None
        if value:
            return str(value)
    return None


_CONTENT_RANGE_RE = re.compile(r"bytes\s+(\d+)-(\d+)/(\d+|\*)")


def _parse_content_range(value: str | None) -> tuple[int, int | None] | None:
    """Parse ``Content-Range: bytes <start>-<end>/<total|*>``."""
    if not value:
        return None
    match = _CONTENT_RANGE_RE.match(value.strip())
    if not match:
        return None
    total = None if match.group(3) == "*" else int(match.group(3))
    return int(match.group(1)), total


def _read_part_meta(meta_path: Path) -> dict | None:
    try:
        recorded = json.loads(meta_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return recorded if isinstance(recorded, dict) else None


def _write_part_meta(
    meta_path: Path,
    url: str,
    validator: str | None,
    total_size: int | None = None,
) -> None:
    payload: dict = {"url": url, "validator": validator}
    if total_size and total_size > 0:
        # The progress watcher uses the expected total to tell a
        # genuinely progressing download from a slow trickle that
        # would never finish within the budget (RC-C/C3).
        payload["total_size"] = total_size
    try:
        meta_path.write_text(json.dumps(payload), encoding="utf-8")
    except OSError as error:
        logging.warning("Could not record download resume state: %s", error)


def remove_apk_origin(app_name: str, arch: str) -> None:
    """Compatibility entry point for callers removing failed provenance."""
    provenance.remove(app_name, arch)


def download_resource(
    url: str,
    name: str = None,
    retries: int | None = None,
    referer: str = None,
    headers: dict | None = None,
    validate_apk: bool = False,
) -> Path:
    if not isinstance(url, str) or not url.strip():
        raise ValueError("download URL must be a non-empty string")
    request_headers = dict(headers or {})
    if referer:
        request_headers["Referer"] = referer
    # APKMirrorのr2.cloudflarestorage URLはRefererが必須
    if not referer and "apkmirror.com" in url:
        request_headers["Referer"] = "https://www.apkmirror.com/"

    # HTTP status/transport retries happen inside cf_aware_get. The outer loop
    # protects against truncated response bodies while streaming to disk.
    #
    # The partial file has a deterministic name and survives a failed
    # attempt: retries (here, in the caller's next pass, or in a later
    # process) resume it with a Range request instead of re-downloading
    # hundreds of MB from byte zero. A server that ignores Range simply
    # restarts the body, which the content-length check below verifies.
    #
    # The part file is bound to the resource it came from: a sidecar
    # records the URL and the response validator (ETag, else
    # Last-Modified). A resume is only attempted when the sidecar
    # matches this URL, the validator is sent back as If-Range, and a
    # 206 is only trusted when its Content-Range starts exactly at the
    # resume offset -- otherwise the bytes on disk could be the head of
    # one resource spliced onto the tail of another (a provider
    # re-upload under the same name) and still pass the size check,
    # which is computed from the same response.
    stream_attempts = 2
    for stream_attempt in range(1, stream_attempts + 1):
        part_path: Path | None = None
        meta_path: Path | None = None
        res = None
        try:
            filepath = Path(name) if name else None
            resume_from = 0
            resume_validator: str | None = None
            attempt_headers = dict(request_headers)
            if filepath is not None and ".." not in filepath.parts:
                candidate_part = filepath.with_name(f".{filepath.name}.part")
                candidate_meta = Path(f"{candidate_part}.meta.json")
                if candidate_part.is_file() and candidate_part.stat().st_size > 0:
                    recorded = _read_part_meta(candidate_meta)
                    if recorded is not None and recorded.get("url") == url:
                        resume_from = candidate_part.stat().st_size
                        resume_validator = recorded.get("validator")
                        attempt_headers["Range"] = f"bytes={resume_from}-"
                        if resume_validator:
                            attempt_headers["If-Range"] = resume_validator
                    else:
                        # The part on disk belongs to another resource
                        # (or predates sidecars): never append to it.
                        candidate_part.unlink(missing_ok=True)
                        candidate_meta.unlink(missing_ok=True)
            res = utils.cf_aware_get(
                url,
                retries=retries,
                stream=True,
                headers=attempt_headers if attempt_headers else None,
                timeout=60,
            )
            final_url = res.url
            safe_final_url = utils.safe_url_for_log(final_url)
            resolved_name = name or utils.extract_filename(
                res, fallback_url=final_url
            )
            # Defense in depth: extract_filename already reduces
            # server-supplied names to a plain file name.  If a name with
            # parent-directory traversal still reaches this point (for
            # example from a direct caller), collapse it to its base name;
            # legitimate caller-chosen paths are left untouched.
            filepath = Path(resolved_name)
            if ".." in filepath.parts:
                filepath = Path(filepath.name)
            if filepath.name.casefold() in APK_ARCHIVE_SUFFIXES:
                filepath = filepath.with_name(f"download{filepath.name}")
            filepath.parent.mkdir(parents=True, exist_ok=True)
            part_path = filepath.with_name(f".{filepath.name}.part")
            meta_path = Path(f"{part_path}.meta.json")
            # HQ-C-06 hazard: remember that a Range was actually sent.
            # If the resolved name then differs from the requested one,
            # a 206 response carries only the *tail* of the resource;
            # writing it into a fresh "wb" part under the new name
            # would silently produce a tail-only file whose size still
            # matches the 206 Content-Length.  That shape must abort
            # (and restart cleanly next attempt), never be written.
            range_requested = resume_from > 0
            name_mismatch = name is not None and Path(name) != filepath
            if name_mismatch:
                # The final path differs from the requested name, so the
                # part the resume was negotiated against is not the part
                # that would be written: do not append.
                resume_from = 0

            status_code = getattr(res, "status_code", 200)
            if range_requested and name_mismatch and status_code == 206:
                part_path.unlink(missing_ok=True)
                meta_path.unlink(missing_ok=True)
                raise IOError(
                    f"server returned a partial (206) response for "
                    f"{safe_final_url} but the resolved file name "
                    f"differs from the requested one; discarding the "
                    "partial tail and restarting"
                )
            if resume_from and status_code == 416:
                # The recorded prefix is at or past the resource's real
                # end (e.g. a complete-but-invalid part): drop it and
                # let the next attempt start from zero.
                part_path.unlink(missing_ok=True)
                meta_path.unlink(missing_ok=True)
                raise IOError(
                    f"server rejected the resume range for {safe_final_url} "
                    "(HTTP 416); discarding the partial file and restarting"
                )
            res.raise_for_status()
            if resume_from and status_code != 206:
                # The server ignored the Range request (or the name was
                # only resolved from this response): the part file does
                # not correspond to this body, so restart cleanly.
                resume_from = 0
                part_path.unlink(missing_ok=True)
                meta_path.unlink(missing_ok=True)
            total_size = int(res.headers.get("content-length", 0) or 0)
            if resume_from:
                parsed_range = _parse_content_range(
                    _header_value(res.headers, "Content-Range")
                )
                if parsed_range is None or parsed_range[0] != resume_from:
                    # A 206 whose range does not start where the part
                    # file ends would splice two bodies together.
                    part_path.unlink(missing_ok=True)
                    meta_path.unlink(missing_ok=True)
                    raise IOError(
                        f"server returned an unexpected Content-Range for "
                        f"{safe_final_url}; discarding the partial file "
                        "and restarting"
                    )
                response_validator = _header_value(
                    res.headers, "ETag"
                ) or _header_value(res.headers, "Last-Modified")
                if (
                    resume_validator
                    and response_validator
                    and response_validator != resume_validator
                ):
                    part_path.unlink(missing_ok=True)
                    meta_path.unlink(missing_ok=True)
                    raise IOError(
                        f"resource changed since the partial download of "
                        f"{safe_final_url}; discarding it and restarting"
                    )
                if parsed_range[1] is not None:
                    total_size = parsed_range[1]
                else:
                    total_size += resume_from
            downloaded_size = resume_from

            # Record (or refresh) the sidecar before streaming so an
            # interrupted attempt leaves a resumable, bound part file.
            _write_part_meta(
                meta_path,
                url,
                _header_value(res.headers, "ETag")
                or _header_value(res.headers, "Last-Modified"),
                total_size=total_size if total_size > 0 else None,
            )
            with part_path.open("ab" if resume_from else "wb") as file:
                for chunk in res.iter_content(chunk_size=1024 * 128):
                    if chunk:
                        file.write(chunk)
                        downloaded_size += len(chunk)

            if downloaded_size <= 0:
                raise IOError(
                    f"downloaded empty response body from {safe_final_url}"
                )
            if total_size > 0 and downloaded_size != total_size:
                raise IOError(
                    f"incomplete download from {safe_final_url}: "
                    f"expected {total_size} bytes, received {downloaded_size}"
                )

            if validate_apk and not apk_cache.is_valid_apk_archive(
                part_path
            ):
                # A complete download that fails validation must not be
                # kept as a resume base: the next attempt would request
                # bytes=<full-size>- and 416-loop on this destination
                # forever.
                part_path.unlink(missing_ok=True)
                meta_path.unlink(missing_ok=True)
                raise IOError(
                    f"downloaded response is not a valid APK archive from "
                    f"{safe_final_url}"
                )

            part_path.replace(filepath)
            meta_path.unlink(missing_ok=True)
            logging.info(
                'URL: %s [%d/%d] -> "%s" [1]',
                safe_final_url,
                downloaded_size,
                total_size,
                filepath,
            )
            return filepath
        except Exception as error:
            if isinstance(error, utils.BotProtectionError):
                raise
            kept = (
                part_path.stat().st_size
                if part_path is not None and part_path.is_file()
                else 0
            )
            if kept:
                logging.warning(
                    "Keeping %d partial byte(s) in %s for a resumed retry",
                    kept,
                    part_path,
                )
            if stream_attempt >= stream_attempts:
                raise
            wait = utils.retry_after_seconds(None, stream_attempt)
            logging.warning(
                "APK stream failed on attempt %d/%d (%s); retrying in %.1fs",
                stream_attempt,
                stream_attempts,
                error,
                wait,
            )
            time.sleep(wait)
        finally:
            if res is not None:
                res.close()

    raise RuntimeError(f"download failed unexpectedly: {url}")


def _manifest_offenders(files: list[Path]) -> list[Path]:
    """Files whose name is pinned in the tools manifest but whose bytes differ.

    Files the manifest does not name are not this check's business
    (patch bundles etc.); a pinned executable that fails verification
    must never be used, whether it came from the network or from the
    restored tools cache (audit M-18).
    """
    from src import tool_manifest

    pins = tool_manifest.load_manifest()
    offenders: list[Path] = []
    for path in files:
        for pin in pins.values():
            if path.name in pin.assets:
                try:
                    tool_manifest.verify_tool_file(pin, path)
                except Exception as error:
                    logging.error("❌ %s", error)
                    offenders.append(path)
                break
    return offenders


def download_required(source: str) -> tuple[list[Path], str]:
    source_path = Path("sources") / f"{source}.json"
    with source_path.open(encoding="utf-8") as json_file:
        repos_info = json.load(json_file)

    if isinstance(repos_info, dict) and "bundle_url" in repos_info:
        # HQ-H-20: the bundle_url path fetched patch/integration/CLI
        # bytes with no digest verification at all.  It is disabled:
        # sources must resolve through pinned/verified releases.
        from src.tool_manifest import ToolManifestError

        raise ToolManifestError(
            "bundle_url sources are refused (HQ-H-20): unverified bundle "
            "downloads are disabled; pin the source in tools-manifest.json"
        )
    
    name = repos_info[0]["name"]
    downloaded_files = []

    # tools/<name>/ にキャッシュ済みファイルがあればAPIを叩かずそちらを使う
    tools_dir = Path("tools") / name
    if tools_dir.exists():
        cached = [f for f in tools_dir.iterdir()
                  if f.is_file() and not f.name.endswith(".asc") and f.stat().st_size > 0]
        # 2026-12-11: manifest pins cover only named executables; a
        # corrupt patch bundle restored from the Actions tools cache
        # was used unverified (and could be re-uploaded into the
        # draft cache, where a manifest would certify the damage).
        # Structurally corrupt cache files are deleted and the leg
        # falls through to a fresh verified download.
        from src.patch_bundle_cache import verify_tool_file_bytes

        corrupt = [f for f in cached if not verify_tool_file_bytes(f)]
        for bad in corrupt:
            logging.error(
                "❌ Cached tool file %s is structurally corrupt; "
                "deleting it and re-fetching",
                bad,
            )
            bad.unlink(missing_ok=True)
        if corrupt:
            cached = [f for f in cached if f not in corrupt]
            # A partial set must not be used as if complete.
            cached = []
        offenders = _manifest_offenders(cached) if cached else []
        for bad in offenders:
            # A pinned executable that fails verification poisons the
            # whole cache entry: delete it and re-fetch rather than
            # trusting the remaining files' provenance.
            bad.unlink(missing_ok=True)
        if cached and not offenders:
            logging.info(f"📦 Using pre-downloaded tools from {tools_dir} ({len(cached)} files)")
            for f in cached:
                dest = Path(f.name)
                # Always overwrite: a stale jar left in the working
                # directory by an older run must not shadow the cached
                # (verified) one.
                shutil.copy2(f, dest)
                downloaded_files.append(dest)
            return downloaded_files, name
        elif cached:
            logging.warning(
                f"⚠️  tools/{name}/ cache failed tools-manifest verification — falling back to GitHub API"
            )
            cached = []
        else:
            logging.warning(f"⚠️  tools/{name}/ exists but is empty — falling back to GitHub API")

    # キャッシュなし → 従来通りGitHub APIから取得
    logging.info(f"⬇️  Downloading tools for {name} from GitHub API")
    for repo_idx, repo_info in enumerate(repos_info[1:]):
        user = repo_info['user']
        repo = repo_info['repo']
        tag = repo_info['tag']
        # sources/*.json の規約: 1番目のリポジトリ=CLI、それ以降=パッチバンドル。
        is_cli_repo = repo_idx == 0

        # A CLI repo pinned in tools-manifest.json is fetched at the
        # pinned tag (not the configured floating selector) and its
        # assets are verified below (audit M-14/M-16).
        from src import tool_manifest

        pin = tool_manifest.tool_for_repo(user, repo)
        if pin is not None:
            tag = pin.version

        try:
            if repo_info.get("codeberg"):
                release = utils.detect_codeberg_release(user, repo, tag)
            elif repo_info.get("gitlab"):
                release = utils.detect_gitlab_release(user, repo, tag)
            else:
                # CLI follows GitHub's "releases/latest" (stable only); patch
                # bundles keep following the newest release, pre-releases
                # included -- unless the source opts out.  A bundle whose
                # pre-releases target a different package (SwiftKey beta,
                # 2026-12-26) must stay on stable releases, or list-versions
                # finds no compatible patch for the registered package.
                release = utils.detect_github_release(
                    user,
                    repo,
                    tag,
                    include_prereleases=repo_info.get(
                        "include_prereleases", not is_cli_repo
                    ),
                )
        except Exception as e:
            logging.error(f"❌ Could not fetch release for {user}/{repo}@{tag}: {e}")
            continue

        assets = release.get("assets", [])

        # sources/*.json の規約: 1番目のリポジトリエントリ=CLI/マネージャー、
        # それ以降=パッチバンドル。以前は repo名が文字列 "morphe-cli" /
        # "morphe-patches" と一致するかで判定していたが、上流のリポジトリ改名
        # （例: morphe-cli → morphe-desktop）でこの判定が崩れて何もダウンロード
        # されなくなっていた。位置ベースの判定にして改名に強くする。
        matched_any = False

        if is_cli_repo:
            for asset in assets:
                aname = asset["name"]
                if aname.endswith((".asc", ".sig", ".sha256", ".sha512", ".md5")):
                    continue
                # 拡張子だけで判定（CLIのファイル名は上流が自由に変更できる）。
                # .mpp はMorphe系パッチ形式、.jar はCLI本体（sources/javadocは除く）。
                if aname == "reseam-linux-x64" or aname.endswith(".mpp") or (
                    aname.endswith(".jar")
                    and "sources" not in aname.lower()
                    and "javadoc" not in aname.lower()
                ):
                    matched_any = True
                    filepath = download_resource(asset["browser_download_url"])
                    try:
                        tool_manifest.verify_downloaded_bytes(pin, asset, filepath)
                    except Exception:
                        filepath.unlink(missing_ok=True)
                        raise
                    downloaded_files.append(filepath)
        else:
            for asset in assets:
                if asset["name"].endswith(".asc"):
                    continue
                matched_any = True
                filepath = download_resource(asset["browser_download_url"])
                try:
                    tool_manifest.verify_downloaded_bytes(pin, asset, filepath)
                except Exception:
                    filepath.unlink(missing_ok=True)
                    raise
                downloaded_files.append(filepath)

        if not matched_any:
            role = "CLI" if is_cli_repo else "patches"
            available = [a["name"] for a in assets] or ["(no assets in release)"]
            logging.error(
                f"❌ No {role} asset matched for {user}/{repo}@{tag}. "
                f"Available assets: {available}"
            )

    return downloaded_files, name

def download_from_bundle(bundle_info: dict) -> tuple[list[Path], str]:
    """Disabled (HQ-H-20): unverified bundle downloads are refused.

    The former implementation fetched patches/integrations from a
    ``bundle_url`` document and a floating ReVanced CLI ``latest``
    release, with no digest verification and failures downgraded to
    warnings.  Both paths are removed; sources must resolve through
    tools-manifest.json pins / verified release digests instead.
    """
    from src.tool_manifest import ToolManifestError

    raise ToolManifestError(
        "bundle_url downloads are disabled (HQ-H-20): unverified bundle "
        "and floating 'latest' CLI paths are refused"
    )


# Structured failure codes (W2-65): the identity-class codes mean
# the payload itself was judged and rejected (wrong package /
# version / signer) -- re-downloading the same bytes
# cannot help, and callers must not classify them as download
# failures.  Everything else is a transfer/resolution failure.
IDENTITY_ERROR_CODES = frozenset(
    {
        "APK_PACKAGE_MISMATCH",
        "APK_VERSION_MISMATCH",
        "APK_SIGNER_MISMATCH",
        "APK_VALIDATION_FAILED",
    }
)


def error_code_of(error: BaseException) -> str:
    """Structured code for an exception (W2-65).

    Exceptions raised by the identity/validation layer carry their
    own ``code``; the rest are classified by type, never by message
    prose.
    """
    code = getattr(error, "code", None)
    if isinstance(code, str) and code:
        return code
    if isinstance(error, utils.BotProtectionError):
        return "PROVIDER_BOT_PROTECTION"
    if isinstance(error, TimeoutError):
        return "DOWNLOAD_TIMEOUT"
    return "APK_DOWNLOAD_FAILED"


def aggregate_error_code(codes: list[str]) -> str:
    """Collapse per-attempt codes into one platform result code.

    All-identity failures keep the identity verdict (the uniform
    code, or APK_VALIDATION_FAILED when several identity codes
    mix); a uniform transfer code is kept as-is; anything mixed is
    a download failure.
    """
    if not codes:
        return "APK_DOWNLOAD_FAILED"
    unique = set(codes)
    if len(unique) == 1:
        return codes[0]
    if unique <= IDENTITY_ERROR_CODES:
        return "APK_VALIDATION_FAILED"
    return "APK_DOWNLOAD_FAILED"


class DownloadResult(tuple):
    """(filepath, version) pair returned by download_platform.

    Behaves exactly like the historical 2-tuple for unpacking and equality,
    and additionally carries ``reason``: why the platform produced no APK
    (None on success). Callers that only unpack the pair are unaffected;
    callers that diagnose failures can read the reason instead of getting
    a bare (None, None) with the cause lost.

    Also carries ``code``: the structured error category (W2-65),
    aggregated from the per-attempt exception codes via
    :func:`aggregate_error_code`.  None on success.
    """

    def __new__(
        cls,
        filepath: Path | None,
        version: str | None,
        reason: str | None = None,
        code: str | None = None,
        cached: bool = False,
    ) -> "DownloadResult":
        self = super().__new__(cls, (filepath, version))
        self.filepath = filepath
        self.version = version
        self.reason = reason
        self.code = code
        # True when the bytes came from the base-APK cache rather
        # than from this provider in this run; callers must not
        # credit the provider's success history for it (PDCA P-56).
        self.cached = cached
        return self


def _signer_observation_kwargs(app_name, provider):
    """PDCA P-05 wiring: pass app/provider to the signer-observation
    registry check in validate_identity (batch 9). Filtered by the
    callee signature so this tree also runs before that registry
    change is integrated; once integrated both kwargs flow through.
    """
    try:
        params = inspect.signature(apk_identity.validate_identity).parameters
    except (TypeError, ValueError):
        return {}
    kwargs = {"signer_app_name": app_name, "signer_provider": provider}
    return {key: value for key, value in kwargs.items() if key in params}


def download_platform(
    app_name: str,
    platform: str,
    cli: str,
    patches: str,
    arch: str = None,
    version_candidates: list[VersionCandidate] | None = None,
) -> tuple[Path | None, str | None]:
    try:
        config = providers.load_config(app_name, platform)
        if config is None:
            logging.info(f"⏭️  {platform}: no config for {app_name}, skipping")
            return DownloadResult(
                None, None, f"no config for {app_name}", code="NO_PROVIDER_CONFIG"
            )

        if arch:
            config['arch'] = arch

        cache_enabled = config.get("cache", True) is not False

        required_abi = arch or config.get("arch")
        # Provider-aware pin: an F-Droid rebuild carries the F-Droid
        # signer, so the developer pin must not gate this route (P-06).
        expected_cert = providers.signing_cert_sha256(app_name, platform)

        def _gate_downloaded(
            filepath: Path,
            candidate: VersionCandidate | None,
            *,
            explicit_version: bool = False,
            signer_provider: str | None = None,
        ) -> None:
            """Identity + ABI gate shared by every acquisition path here.

            Package/version are verified from the file itself (a provider
            URL is not evidence), the signer is verified fail-closed when
            the metadata pins one (and, unpinned, must at least be a
            valid uniform signer set -- HQ #8), an explicit version
            gates strictly on name AND resolved versionCode (HQ #7),
            and a file whose native libraries cannot serve the target
            ABI is discarded here -- while the caller can still fall
            back -- instead of failing the whole build after every
            provider has been tried.
            """
            if candidate is not None and not candidate.code:
                discovered = discovered_version_code(
                    config.get("package", ""), candidate.canonical
                )
                if discovered:
                    candidate = VersionCandidate(
                        name=candidate.name, code=discovered
                    )
            apk_identity.validate_identity(
                filepath,
                config.get("package", ""),
                candidate,
                expected_signing_cert_sha256=expected_cert,
                strict_version=explicit_version,
                require_signer=True,
                **_signer_observation_kwargs(
                    app_name, signer_provider or platform
                ),
            )
            apk_validation.validate_required_abi(filepath, required_abi)

        def _restore_cached(
            version: str,
            candidate: VersionCandidate | None = None,
            *,
            explicit_version: bool = False,
        ) -> Path | None:
            # No externally resolved versionCode: still restore.
            # The cached file was staged only after passing the
            # identity gate; below, its own manifest code is
            # adopted (after package + versionName match) so the
            # strict gate checks name AND code plus signer pin on
            # the actual bytes (viber 26.1.2.0, run 48785185303).
            cached = apk_cache.restore(
                config.get("package", ""),
                version,
                app_name,
                arch=required_abi,
            )
            if cached is None:
                return None
            try:
                # A cache hit must pass the same identity + signer +
                # ABI gate as a fresh download. The cache's own checks
                # are structural only, so a mislabelled or wrong-signer
                # file staged earlier would otherwise be trusted here
                # (and, for direct download_platform consumers, never
                # re-gated at all). On rejection the staged asset is
                # evicted so the poisoned entry cannot be restored
                # again on the next build.
                # W1-06: gate with the caller's full candidate (name AND
                # code) when one exists -- a name-only candidate here made
                # the cache-restore gate weaker than the fresh path, so a
                # same-name/wrong-code asset passed restore and failed
                # only downstream (or, for direct consumers, never).
                gate_candidate = (
                    candidate
                    if candidate is not None
                    else VersionCandidate(name=version)
                )
                if explicit_version and not gate_candidate.code:
                    discovered = discovered_version_code(
                        config.get("package", ""), version
                    )
                    if discovered:
                        gate_candidate = VersionCandidate(
                            name=gate_candidate.name, code=discovered
                        )
                    else:
                        identity = apk_identity.read_identity(cached)
                        if (
                            identity.package_name
                            != config.get("package", "")
                            or not gate_candidate.name_matches(
                                identity.version_name
                            )
                            or not identity.version_code
                        ):
                            raise apk_identity.ApkIdentityError(
                                "cached APK identity "
                                f"{identity.package_name} "
                                f"{identity.version_name} "
                                f"({identity.version_code or '?'}) "
                                "does not match requested "
                                f"{config.get('package', '')} {version}"
                            )
                        gate_candidate = VersionCandidate(
                            name=gate_candidate.name,
                            code=identity.version_code,
                        )
                _gate_downloaded(
                    cached,
                    gate_candidate,
                    explicit_version=explicit_version,
                    # Cache bytes may have come from any provider;
                    # attributing them to this platform could fake
                    # a signer change for it.
                    signer_provider="unknown",
                )
            except Exception as error:
                logging.warning(
                    "⚠️  %s: discarding cached %s: %s",
                    platform,
                    cached.name,
                    error,
                )
                cached.unlink(missing_ok=True)
                apk_cache.evict(config.get("package", ""), version)
                return None
            return cached


        # Support direct_url: skip version resolution and download directly.
        # If the caller already resolved patch compatibility, that version is
        # authoritative over a hand-maintained provider pin.
        direct_url = config.get("direct_url")
        if direct_url:
            logging.info(f"🔗 {platform}: using direct_url for {app_name}")
            try:
                version = (
                    version_candidates[0].canonical
                    if version_candidates
                    else config.get("version") or None
                )
                if not version:
                    try:
                        platform_mod = providers.MODULES.get(platform)
                        if platform_mod and hasattr(platform_mod, "get_latest_version"):
                            version = platform_mod.get_latest_version(app_name, config)
                    except Exception as error:
                        logging.warning(
                            f"⚠️  {platform}: get_latest_version failed for "
                            f"{app_name}: {type(error).__name__}: {error}"
                        )
                if not version:
                    # Version resolution must not consult a provider the
                    # app metadata excluded: load_config synthesizes
                    # configs for several providers, so an excluded one
                    # could otherwise still supply the version string.
                    excluded = set(providers.excluded_providers(app_name))
                    fallback_platforms = [
                        provider
                        for provider in providers.DOWNLOAD_PRIORITY
                        if provider != platform and provider not in excluded
                    ]
                    for fb_platform in fallback_platforms:
                        try:
                            fb_config = providers.load_config(
                                app_name,
                                fb_platform,
                            )
                            if fb_config is None:
                                continue
                            fb_mod = providers.MODULES.get(fb_platform)
                            if fb_mod and hasattr(fb_mod, "get_latest_version"):
                                version = fb_mod.get_latest_version(app_name, fb_config)
                                if version:
                                    logging.info(f"🔍 {platform}: resolved version {version} for {app_name} via {fb_platform} fallback")
                                    break
                        except Exception as e:
                            logging.info(f"direct_url version fallback via {fb_platform} failed: {e}")
                            continue
                # RC-C P-A1: an unresolved version used to degrade to the
                # literal string "latest", the identity gate was then called
                # with candidate=None (NO version check at all) and success
                # was recorded under the false version. Keep it unresolved
                # here; after the download the APK's own manifest identity
                # supplies the real version and the gate runs against it.
                package = config.get("package")
                # HQ #7: explicit only when the patch bundle or a
                # configured version selected this release; a
                # latest/manifest-derived version is not explicit.
                direct_explicit = bool(version_candidates) or bool(
                    config.get("version")
                )
                if cache_enabled and package and version:
                    cached = _restore_cached(
                        version,
                        version_candidates[0] if version_candidates else None,
                        explicit_version=direct_explicit,
                    )
                    if cached:
                        provenance.record(
                            app_name,
                            version,
                            "cache",
                            cached,
                            arch,
                            cached=True,
                            config=config,
                        )
                        return DownloadResult(cached, version, cached=True)

                filepath = _call_with_progress_timeout(
                    lambda: download_resource(
                        direct_url,
                        # HQ-C-06: pass a deterministic target name so
                        # the Range-resume seam actually engages on
                        # retries (it keys off ``name=``); without it
                        # every retry restarted from byte zero.
                        name=f"{app_name}-{platform}-direct.apk",
                        validate_apk=True,
                    ),
                    _effective_attempt_timeout(run_budget.run_remaining()),
                    f"{platform} direct_url download for {app_name}",
                    # download_resource writes its part files into the
                    # working directory; that IS this leg's download
                    # directory (audit A-C3: pass it explicitly instead
                    # of relying on the default).
                    progress_dir=Path("."),
                )
                if not apk_cache.is_valid_apk_archive(
                    filepath
                ):
                    filepath.unlink(missing_ok=True)
                    raise ValueError("direct_url returned a non-APK response")
                if not version:
                    try:
                        version = apk_identity.read_identity(filepath).version_name
                    except Exception as error:
                        filepath.unlink(missing_ok=True)
                        raise ValueError(
                            f"direct_url version unresolved and APK identity "
                            f"unreadable for {app_name}: {error}"
                        ) from error
                    if not version:
                        filepath.unlink(missing_ok=True)
                        raise ValueError(
                            f"direct_url version unresolved for {app_name}"
                        )
                    logging.info(
                        f"🔍 {platform}: resolved version {version} for "
                        f"{app_name} from the downloaded APK manifest"
                    )
                # HQ #7: gate against the full candidate (name AND
                # code) when one selected this version; the old
                # name-only candidate dropped the versionCode here.
                direct_candidate = (
                    version_candidates[0]
                    if version_candidates
                    and version_candidates[0].canonical == version
                    else None
                )
                if direct_candidate is None:
                    pin = pinned_candidate(config)
                    direct_candidate = (
                        pin
                        if pin and pin.canonical == version
                        else VersionCandidate(name=version)
                    )
                try:
                    _gate_downloaded(
                        filepath,
                        direct_candidate,
                        explicit_version=direct_explicit,
                    )
                except Exception:
                    filepath.unlink(missing_ok=True)
                    raise
                logging.info(f"✅ {platform}: downloaded {app_name} via direct_url -> {filepath.name} (version={version})")
                if cache_enabled and package and version:
                    apk_cache.stage(
                        filepath,
                        package,
                        version,
                        platform,
                        arch=required_abi,
                    )
                provenance.record(
                    app_name,
                    version,
                    platform,
                    filepath,
                    arch,
                    config=config,
                )
                return DownloadResult(filepath, version)
            except Exception as e:
                logging.error(f"❌ {platform}: direct_url download failed for {app_name}: {type(e).__name__}: {e}")
                return DownloadResult(
                    None,
                    None,
                    f"direct_url download failed: {type(e).__name__}: {e}",
                    code=error_code_of(e),
                )

        pinned = pinned_candidate(config)
        configured_fallbacks = configured_fallback_candidates(config)

        if platform == "github":
            # GitHub releases carry the version in the tag. Bundle candidates
            # are authoritative here too: a pinned-version GitHub release must
            # be reachable, not just the floating latest. Only when the caller
            # supplied no candidates do we fall back to the configured pin and
            # then to the latest release.
            candidates: list[VersionCandidate] = (
                list(version_candidates) if version_candidates else []
            )
            if not candidates:
                candidates = [pinned] if pinned else []
            if not candidates:
                try:
                    latest = providers.MODULES["github"].get_latest_version(
                        app_name, config
                    )
                    candidates = (
                        [VersionCandidate(name=str(latest))] if latest else []
                    )
                except Exception as e:
                    logging.error(f"❌ github: get_latest_version failed for {app_name}: {e}")
                    return DownloadResult(
                        None,
                        None,
                        f"get_latest_version failed: {type(e).__name__}: {e}",
                        code=error_code_of(e),
                    )
        elif version_candidates is not None:
            # The caller got these candidates from the patch bundle. They are
            # authoritative for APK-store providers; configured version/versionCode
            # pins are fallback metadata only and must never override them.
            candidates = list(version_candidates)
            if candidates and pinned:
                logging.info(
                    "🧩 %s: patch compatibility overrides configured pin %s for %s",
                    platform,
                    pinned.describe(),
                    app_name,
                )
            elif not candidates and pinned:
                candidates = [pinned]
        else:
            candidates = [pinned] if pinned else []
            if not candidates:
                candidates = utils.get_supported_version_candidates(
                    config["package"], cli, patches
                )

        candidates.extend(configured_fallbacks)
        platform_module = providers.MODULES[platform]
        # HQ #7: candidates from the patch bundle / config pin /
        # configured fallbacks are explicit versions (strict gate);
        # only the get_latest_version fallback below is not.
        explicit_candidates = bool(candidates)

        if not candidates:
            logging.warning(f"⚠️  {platform}: CLI/patch version lookup failed for {app_name}, falling back to get_latest_version")
            try:
                latest = platform_module.get_latest_version(app_name, config)
                candidates = (
                    [VersionCandidate(name=str(latest))] if latest else []
                )
            except Exception as e:
                logging.error(f"❌ {platform}: get_latest_version failed for {app_name}: {type(e).__name__}: {e}")
                return DownloadResult(
                    None,
                    None,
                    f"get_latest_version failed: {type(e).__name__}: {e}",
                    code=error_code_of(e),
                )

        if not candidates:
            logging.error(f"❌ {platform}: could not resolve any version for {app_name}")
            return DownloadResult(
                None,
                None,
                f"could not resolve any version for {app_name}",
                code="VERSION_RESOLUTION_FAILED",
            )

        def _fetch_candidate(
            candidate: VersionCandidate, version: str
        ) -> DownloadResult:
            """Resolve, download and validate one candidate (raises on failure)."""
            candidate_resolver = getattr(
                platform_module, "get_download_link_for_candidate", None
            )
            if candidate_resolver:
                # Providers whose resolver accepts the effective target
                # arch (APKPure's ABI pre-check) get it explicitly: the
                # build's target is ``arch or config['arch']``, which a
                # config-only lookup inside the provider cannot see.
                if "required_arch" in inspect.signature(
                    candidate_resolver
                ).parameters:
                    download_link = candidate_resolver(
                        candidate,
                        app_name,
                        config,
                        required_arch=required_abi,
                    )
                else:
                    download_link = candidate_resolver(
                        candidate, app_name, config
                    )
            else:
                download_link = None
                alias_errors: list[str] = []
                for alias in candidate.aliases(platform):
                    try:
                        download_link = platform_module.get_download_link(
                            alias, app_name, config
                        )
                        if download_link:
                            if alias != version:
                                logging.info(
                                    "🔧 %s: matched %s using alias %s",
                                    platform,
                                    candidate.describe(),
                                    alias,
                                )
                            break
                    except Exception as alias_error:
                        alias_errors.append(
                            f"{alias}: {type(alias_error).__name__}: "
                            f"{alias_error}"
                        )
                if not download_link and alias_errors:
                    raise ValueError("; ".join(alias_errors))
            if not download_link:
                raise ValueError("provider returned no download link")

            download_spec = normalize_download(download_link)
            referer = providers.referer(platform, app_name, config)
            filepath = download_resource(
                download_spec.url,
                # HQ-C-06: deterministic per-candidate target name so
                # Range resume engages on candidate retries instead of
                # re-downloading from byte zero every time.
                name=f"{app_name}-{platform}-{version}.apk",
                referer=(
                    None if "Referer" in download_spec.headers else referer
                ),
                headers=download_spec.headers,
                validate_apk=True,
            )
            if not apk_cache.is_valid_apk_archive(
                filepath
            ):
                filepath.unlink(missing_ok=True)
                raise ValueError(
                    "provider returned HTML or a corrupt APK archive"
                )
            try:
                _gate_downloaded(
                    filepath, candidate, explicit_version=explicit_candidates
                )
            except Exception:
                filepath.unlink(missing_ok=True)
                raise
            if cache_enabled:
                apk_cache.stage(
                    filepath,
                    config.get("package", ""),
                    version,
                    platform,
                    arch=required_abi,
                )
            provenance.record(
                app_name,
                version,
                platform,
                filepath,
                arch,
                config=config,
            )
            logging.info(
                "✅ %s: downloaded %s v%s -> %s",
                platform,
                app_name,
                version,
                filepath.name,
            )
            return DownloadResult(filepath, version)

        candidate_limit = max(1, int(os.getenv("APK_VERSION_CANDIDATES", "5")))
        attempted: set[tuple[str, str | None]] = set()
        candidate_errors: list[str] = []
        candidate_codes: list[str] = []
        chain_timeout = _effective_chain_timeout()
        chain_start = time.monotonic()
        for candidate_index, candidate in enumerate(
            candidates[:candidate_limit]
        ):
            candidate_key = (candidate.name, candidate.code)
            if candidate_key in attempted:
                continue
            attempted.add(candidate_key)
            version = candidate.canonical
            logging.info(
                "🔍 %s: trying compatible version %s for %s",
                platform,
                candidate.describe(),
                app_name,
            )

            # Cache-first hybrid (2026-12-26, all apps): only the
            # first candidate -- the bundle-specified latest in
            # this scope -- may win from cache inside a platform
            # walk.  An older cache hit here would pre-empt every
            # later platform's attempt at the latest version; the
            # older-cache fallback is owned by
            # download_apks._download after the full latest round
            # fails, with a below-maximum warning.  Older
            # candidates remain fetchable in this walk.
            if cache_enabled and candidate_index == 0:
                cached = _restore_cached(
                    version, candidate, explicit_version=explicit_candidates
                )
                if cached:
                    provenance.record(
                        app_name,
                        version,
                        "cache",
                        cached,
                        arch,
                        cached=True,
                        config=config,
                    )
                    return DownloadResult(cached, version, cached=True)

            chain_remaining: float | None = None
            if chain_timeout != 0:
                chain_remaining = chain_timeout - (time.monotonic() - chain_start)
                if chain_remaining < _MIN_ATTEMPT_SECONDS:
                    candidate_codes.append("DOWNLOAD_TIMEOUT")
                    candidate_errors.append(
                        f"chain budget exhausted after "
                        f"{time.monotonic() - chain_start:.1f}s; "
                        f"skipping {version}"
                    )
                    logging.warning(
                        "⏱️  %s: download chain budget (%.0fs) exhausted "
                        "for %s; skipping remaining candidates",
                        platform,
                        chain_timeout,
                        app_name,
                    )
                    break

            attempt_start = time.monotonic()
            try:
                result = _call_with_progress_timeout(
                    lambda: _fetch_candidate(candidate, version),
                    _effective_attempt_timeout(chain_remaining),
                    f"{platform} candidate {version} for {app_name}",
                    # _fetch_candidate downloads via download_resource,
                    # whose part files land in the working directory:
                    # this leg's download directory (audit A-C3).
                    progress_dir=Path("."),
                )
                logging.info(
                    "⏱️  %s: candidate %s for %s succeeded in %.1fs",
                    platform,
                    version,
                    app_name,
                    time.monotonic() - attempt_start,
                )
                return result
            except Exception as error:
                attempt_elapsed = time.monotonic() - attempt_start
                candidate_codes.append(error_code_of(error))
                candidate_errors.append(
                    f"{version} ({attempt_elapsed:.1f}s): "
                    f"{type(error).__name__}: {error}"
                )
                logging.warning(
                    "⚠️  %s: compatible version %s failed for %s after "
                    "%.1fs: %s: %s",
                    platform,
                    version,
                    app_name,
                    attempt_elapsed,
                    type(error).__name__,
                    error,
                )
                if isinstance(error, utils.BotProtectionError):
                    logging.warning(
                        "🛑 %s: bot protection detected; skipping remaining "
                        "version candidates for this provider",
                        platform,
                    )
                    break
                if error_code_of(error) in IDENTITY_ERROR_CODES:
                    # HQ-C-01: a deterministic identity/signer
                    # rejection is a property of the bytes this
                    # provider serves for this app, not of the
                    # transfer: walking the remaining candidates
                    # would delete and re-download only to be rejected
                    # again.  Fail fast; transient errors above keep
                    # the normal candidate walk.
                    logging.warning(
                        "🛑 %s: deterministic rejection (%s); skipping "
                        "remaining version candidates for this provider",
                        platform,
                        error_code_of(error),
                    )
                    break

        chain_elapsed = time.monotonic() - chain_start
        logging.error(
            "❌ %s: exhausted %d compatible version candidate(s) for %s "
            "in %.1fs",
            platform,
            len(attempted),
            app_name,
            chain_elapsed,
        )
        reason = (
            f"exhausted {len(attempted)} compatible version candidate(s) "
            f"in {chain_elapsed:.1f}s"
        )
        if candidate_errors:
            reason += ": " + "; ".join(candidate_errors[-3:])
        return DownloadResult(
            None, None, reason, code=aggregate_error_code(candidate_codes)
        )

    except Exception as e:
        logging.error(f"❌ {platform}: unexpected error for {app_name}: {type(e).__name__}: {e}")
        return DownloadResult(
            None, None, f"unexpected error: {type(e).__name__}: {e}",
            code=error_code_of(e),
        )

def download_apkeditor() -> Path:
    # APKEditor executes inside the privileged build job, so it is
    # pinned by tools-manifest.json (exact tag + SHA-256) instead of
    # floating on "latest" (audit M-17).  Verification failure deletes
    # the download and raises -- never fall back to an unverified jar.
    from src import tool_manifest

    pin = tool_manifest.get_tool("apkeditor")
    release = utils.detect_github_release(
        pin.user, pin.repo, pin.version, include_prereleases=False
    )
    for asset in release["assets"]:
        if asset["name"] not in pin.assets:
            continue
        # Audit A-Min-R2: the APKEditor fetch answers to the run
        # budget like every other download in this module — timeout
        # is min(per-attempt cap, remaining budget), and an exhausted
        # budget refuses to start (TimeoutError from
        # _effective_attempt_timeout).
        path = _call_with_timeout(
            lambda: download_resource(asset["browser_download_url"]),
            _effective_attempt_timeout(run_budget.run_remaining()),
            f"APKEditor {pin.version} download",
        )
        try:
            tool_manifest.verify_tool_file(pin, path, asset_name=asset["name"])
        except Exception:
            path.unlink(missing_ok=True)
            raise
        logging.info("🔒 APKEditor %s verified against tools manifest", pin.version)
        return path
    raise RuntimeError(
        f"pinned APKEditor asset not found in {pin.user}/{pin.repo}@{pin.version}: "
        f"{sorted(pin.assets)}"
    )


def download_with_justapk(
    package: str,
    version: str,
    output_dir: Path | None = None,
    arch: str | None = None,
) -> Path:
    """Download an APK through justapk's mobile-source fallback.

    When ``arch`` is requested it is forwarded to justapk only if the
    installed release's ``download()`` accepts an ``arch`` argument (the
    pinned justapk==0.1.1 does not expose one). Otherwise the downloaded
    archive is ABI-checked after the fact and a variant that lacks the
    requested ABI is rejected, so the caller's fallback chain moves on
    instead of accepting the wrong variant.

    justapk's own XAPK auto-conversion is disabled: it merges splits
    at the file level and drops every config split's
    ``resources.arsc`` ("can't merge resource tables without aapt2"),
    silently destroying all locale/density resources. Split bundles
    are instead merged by :func:`_normalize_justapk_bundle` through
    the APKEditor merge shared with the browser download path.
    """
    from justapk import APKDownloader

    # Mirror the defensive style of the arch forwarding below: only
    # pass auto_convert_xapk if the installed release accepts it.
    init_parameters = inspect.signature(APKDownloader.__init__).parameters
    if "auto_convert_xapk" in init_parameters:
        downloader = APKDownloader(auto_convert_xapk=False)
    else:
        downloader = APKDownloader()
    kwargs: dict = {
        "version": version,
        "output_dir": output_dir or Path("."),
    }
    arch_forwarded = False
    if arch:
        parameters = inspect.signature(downloader.download).parameters
        if "arch" in parameters:
            kwargs["arch"] = arch
            arch_forwarded = True
    # justapk manages its own transfer with no timeout of its own; run
    # it under the same attempt/run budget seam as every other path so
    # a stalled justapk cannot outlive the download run (C1-03 leg 2).
    result = _call_with_timeout(
        lambda: downloader.download(package, **kwargs),
        _effective_attempt_timeout(run_budget.run_remaining()),
        f"justapk download of {package} {version}",
    )
    filepath = Path(result.path)
    if not filepath.is_file() or filepath.stat().st_size <= 0:
        raise IOError(f"justapk returned an invalid APK path: {filepath}")
    filepath = _normalize_justapk_bundle(filepath)
    if arch and not arch_forwarded:
        _reject_apk_without_arch(filepath, arch)
    return filepath


def _normalize_justapk_bundle(filepath: Path) -> Path:
    """Merge a split bundle returned by justapk into a standalone APK.

    Delegates to the browser path's bundle normalization, which merges
    with APKEditor (resource tables preserved) and returns plain APKs
    untouched. Only bundle-suffixed files are candidates; a plain
    ``.apk`` result is returned as-is.
    """
    if filepath.suffix.casefold() not in APK_ARCHIVE_SUFFIXES - {".apk"}:
        return filepath
    from src import browser_fallback

    return browser_fallback._normalize_apk_bundle(filepath)


def _reject_apk_without_arch(filepath: Path, arch: str) -> None:
    """Reject (and remove) an APK whose native ABIs exclude ``arch``.

    Mirrors the expected-ABI semantics of ``apk_validation.validate_apk``:
    an archive with no native libraries is ABI-neutral and passes, as
    does an explicit ``universal`` request.

    Split bundles (.apkm/.apks/.xapk) have no manifest or DEX at the
    container level -- those live in the nested modules -- so
    ``validate_apk`` would reject every bundle outright. Their ABI set
    is the union over the nested modules, which ``apk_abis`` computes.
    """
    from src import apk_validation

    if filepath.suffix.casefold() in APK_ARCHIVE_SUFFIXES - {".apk"}:
        abis = apk_validation.apk_abis(filepath)
    else:
        abis = apk_validation.validate_apk(
            filepath, validate_app_requirements=False
        )
    if arch != "universal" and abis and arch not in abis:
        filepath.unlink(missing_ok=True)
        raise IOError(
            f"downloaded APK provides ABIs {sorted(abis)}, "
            f"not the requested {arch}: {filepath}"
        )


def download_with_apkeep(
    package: str,
    version: str,
    output_dir: Path | None = None,
) -> Path:
    """Download an APK with apkeep when its executable is available."""
    output_dir = output_dir or Path(".")
    executable = shutil.which("apkeep")
    candidates = (
        (Path(".venv") / "Scripts" / "apkeep.exe",)
        if sys.platform == "win32"
        else (Path(".venv") / "bin" / "apkeep",)
    )
    for candidate in candidates:
        if executable is None and candidate.is_file():
            executable = str(candidate)
            break
    if executable is None:
        raise FileNotFoundError("apkeep executable was not found")

    output_dir.mkdir(parents=True, exist_ok=True)
    before = {
        path: path.stat().st_mtime_ns
        for path in output_dir.rglob("*")
        if path.is_file()
    }
    # apkeep is a network client: without a timeout a stalled transfer hangs
    # the whole fallback chain (the other network tool wrappers, e.g.
    # aurora_play, all run under explicit timeouts). The default is generous
    # because apkeep may fetch large split bundles; a timeout raises
    # TimeoutExpired, which the fallback chain treats as a normal failure.
    try:
        apkeep_timeout = float(os.getenv("APKEEP_TIMEOUT_SECONDS", "1800"))
        if apkeep_timeout <= 0:
            apkeep_timeout = 1800.0
    except ValueError:
        apkeep_timeout = 1800.0
    # The standalone default (1800s) is longer than the entire download
    # phase may spend: when an attempt/run budget is active it caps
    # apkeep as well (C1-03). Audit A-C2/M-1: an exhausted budget must
    # refuse to start (the _effective_attempt_timeout raise), never
    # silently disengage the cap and restore the 1800s default; and
    # when a run budget is active the cap applies unconditionally.
    remaining = run_budget.run_remaining()
    budget_bound = _effective_attempt_timeout(remaining)
    if remaining is not None:
        apkeep_timeout = min(apkeep_timeout, budget_bound)
    elif budget_bound > 0:
        apkeep_timeout = min(apkeep_timeout, budget_bound)
    subprocess.run(
        [executable, "-a", f"{package}@{version}", str(output_dir)],
        check=True,
        timeout=apkeep_timeout,
    )
    candidates = [
        path
        for path in output_dir.rglob("*")
        if path.is_file()
        and path.suffix.lower() in {".apk", ".apkm", ".apks", ".xapk"}
        and (path not in before or path.stat().st_mtime_ns > before[path])
    ]
    if not candidates:
        raise IOError(f"apkeep produced no APK for {package}@{version}")
    return max(candidates, key=lambda path: path.stat().st_mtime_ns)


FDROID_ARCHIVE_INDEX_URL = "https://f-droid.org/archive/index-v2.json"
FDROID_ARCHIVE_BASE_URL = "https://f-droid.org/archive"


def download_from_fdroid_archive(
    package: str,
    version: str,
    output_dir: Path | None = None,
) -> Path:
    """Download an APK from the F-Droid Archive repository.

    apkeep's fdroid source reads only the main repository index, so once
    a version rotates into the Archive it fails there with "not found"
    even though the Archive still serves it. The Archive publishes its
    own index; resolve versionName -> versionCode from that live
    metadata (never from config) and fetch the APK file directly.
    """
    output_dir = output_dir or Path(".")
    # Share the resolver's process-level index cache: identity
    # resolution already fetched this index, and re-downloading tens
    # of MB (60s timeout) for a package absent from F-Droid burned
    # the download budget before later fallbacks could run.
    index = fdroid_resolver._fetch_index(FDROID_ARCHIVE_INDEX_URL)
    if index is None:
        raise ValueError("F-Droid Archive index could not be fetched")
    package_entry = (index.get("packages") or {}).get(package)
    if not package_entry:
        raise ValueError(
            f"{package} is not present in the F-Droid Archive index"
        )
    matching_codes = [
        entry["manifest"]["versionCode"]
        for entry in (package_entry.get("versions") or {}).values()
        if str((entry.get("manifest") or {}).get("versionName")) == str(version)
        and (entry.get("manifest") or {}).get("versionCode") is not None
    ]
    if not matching_codes:
        raise ValueError(
            f"{package} {version} is not present in the F-Droid Archive index"
        )
    version_code = max(int(code) for code in matching_codes)
    url = f"{FDROID_ARCHIVE_BASE_URL}/{package}_{version_code}.apk"
    logging.info(
        "🗄️  fdroid-archive: %s %s resolved to versionCode %d",
        package,
        version,
        version_code,
    )
    filepath = download_resource(
        url, name=str(output_dir / f"{package}_{version_code}.apk")
    )
    if not filepath.is_file() or filepath.stat().st_size <= 0:
        raise IOError(
            f"F-Droid Archive returned an invalid APK for {package} {version}"
        )
    return filepath


def download_with_fallback_chain(
    package: str,
    version: str,
    output_dir: Path,
    arch: str | None = None,
) -> Path:
    """Try non-browser downloaders in priority order for any application."""
    errors: list[str] = []
    attempts = (
        (
            "justapk",
            lambda: download_with_justapk(
                package, version, output_dir, arch=arch
            ),
        ),
        ("apkeep", lambda: download_with_apkeep(package, version, output_dir)),
        (
            "fdroid-archive",
            lambda: download_from_fdroid_archive(package, version, output_dir),
        ),
    )
    chain_timeout = _effective_chain_timeout()
    chain_start = time.monotonic()
    for provider, attempt in attempts:
        chain_remaining: float | None = None
        if chain_timeout != 0:
            chain_remaining = chain_timeout - (time.monotonic() - chain_start)
            if chain_remaining < _MIN_ATTEMPT_SECONDS:
                errors.append(
                    f"chain budget exhausted after "
                    f"{time.monotonic() - chain_start:.1f}s; "
                    f"skipping {provider}"
                )
                logging.warning(
                    "⏱️  download chain budget (%.0fs) exhausted; "
                    "skipping %s fallback",
                    chain_timeout,
                    provider,
                )
                break
        attempt_start = time.monotonic()
        try:
            result = _call_with_timeout(
                attempt,
                _effective_attempt_timeout(chain_remaining),
                f"{provider} fallback for {package} {version}",
            )
            if arch:
                # Only the justapk attempt ABI-checks its own result.
                # Apply the same gate to every tool so a wrong-ABI
                # download from apkeep / fdroid-archive is discarded
                # here and the chain moves on, instead of surfacing as
                # a failed build at the caller's final ABI gate.
                _reject_apk_without_arch(result, arch)
            logging.info(
                "⏱️  %s fallback for %s %s succeeded in %.1fs",
                provider,
                package,
                version,
                time.monotonic() - attempt_start,
            )
            return result
        except Exception as error:
            attempt_elapsed = time.monotonic() - attempt_start
            errors.append(
                f"{provider} ({attempt_elapsed:.1f}s): "
                f"{type(error).__name__}: {error}"
            )
            logging.warning(
                "⚠️  %s fallback failed after %.1fs: %s",
                provider,
                attempt_elapsed,
                error,
            )
    raise RuntimeError("all non-browser fallbacks failed: " + "; ".join(errors))
