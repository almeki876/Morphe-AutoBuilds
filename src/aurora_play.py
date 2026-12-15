"""Authenticated Google Play downloads with progress-aware fallback handling.

Google Play remains the preferred APK origin for every app except packages that
are explicitly GitHub-only. Current releases try pinned gplaydl first using the
already configured account/dispenser, then playfetch, then apkeep. A final
fresh-device gplaydl retry remains available as the expensive safety net for
region/device restricted apps. Exact versionCodes use gplaydl first and only
accept a current-release fallback when its manifest exactly matches the
requested candidate.

Transfer commands are not killed merely because a fixed wall-clock duration has
elapsed. Instead, this module watches the actual download directory. A client is
abandoned only when no payload starts within a bounded startup window or when a
started payload stops changing for the configured idle window. Short metadata
and version commands still use ordinary command timeouts.
"""

from __future__ import annotations

import hashlib
import inspect
import json
import logging
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
import zipfile
from collections.abc import Collection
from pathlib import Path

from src import (
    archive_stability,
    apk_identity,
    google_play_metadata,
    local_gplaydl_dispenser,
    play_version_resolver,
    providers,
    run_budget,
    tool_manifest,
)
from src import DEFAULT_GPLAYDL_LOCALES
from src.versioning import VersionCandidate

OFFICIAL_GPLAYDL_COMMAND = "gplaydl"
OFFICIAL_APKEEP_COMMAND = "apkeep"
OFFICIAL_PLAYFETCH_COMMAND = "playfetch"
def _supported_tool_version(name: str) -> str:
    """Exact client version this module accepts, from the pin manifest.

    The manifest pin is the single source of truth: a verified pin
    bump (manual or auto-tracked) must not leave a stale hardcoded
    version here rejecting the newly pinned client.
    """
    return tool_manifest.get_tool(name).version
APKEEP_GOOGLE_PLAY_OPTIONS = (
    "device=px_9a,locale=ja_JP,timezone=Asia/Tokyo,split_apk=true"
)

_COMMAND_CAPS = {
    "version": 8.0,
    "playfetch": 45.0,
    "apkeep": 45.0,
    "gplaydl": 45.0,
    "generic": 45.0,
}
_TRANSFER_START_TIMEOUT_SECONDS = 90.0
_TRANSFER_IDLE_TIMEOUT_SECONDS = 60.0
_TRANSFER_POLL_SECONDS = 0.5


class GooglePlayDisabled(RuntimeError):
    """Raised when repository policy forbids Google Play for an app."""


class GooglePlayTimeout(RuntimeError):
    """Raised when a Play client makes no useful progress for too long."""


def google_play_enabled(package: str) -> bool:
    """Return whether Google Play may be used for this package.

    A7-04: the policy is no longer a hardcoded package set here; it
    lives in app metadata (``"google_play_enabled": false``) and is
    read through ``src.providers``.  A package with no metadata entry
    keeps the historical default (enabled).
    """
    app_name = providers.app_name_for_package(package)
    if app_name is None:
        return True
    return providers.google_play_enabled(app_name)


def _env_seconds(name: str, default: float) -> float:
    raw = os.getenv(name, "").strip()
    if raw:
        try:
            return max(1.0, float(raw))
        except ValueError as error:
            logging.warning("Ignoring invalid %s=%r: %s", name, raw, error)
    return default


def _command_kind(command: list[str]) -> str:
    rendered = " ".join(command)
    if command and command[-1] in {"version", "--version"}:
        return "version"
    if "playfetch" in rendered:
        return "playfetch"
    if "apkeep" in rendered:
        return "apkeep"
    if "gplaydl" in rendered or "src.gplaydl_profile_retry" in rendered:
        return "gplaydl"
    return "generic"


def _command_timeout(command: list[str]) -> float:
    kind = _command_kind(command)
    env_name = {
        "version": "GPLAY_VERSION_TIMEOUT_SECONDS",
        "playfetch": "GPLAY_PLAYFETCH_TIMEOUT_SECONDS",
        "apkeep": "GPLAY_APKEEP_TIMEOUT_SECONDS",
        "gplaydl": "GPLAY_GPLAYDL_TIMEOUT_SECONDS",
        "generic": "GPLAY_COMMAND_TIMEOUT_SECONDS",
    }[kind]
    return _env_seconds(env_name, _COMMAND_CAPS[kind])


def _transfer_progress_dir(command: list[str]) -> Path | None:
    """Infer the payload directory for known Google Play transfer commands."""
    kind = _command_kind(command)
    if kind == "version":
        return None
    try:
        if kind == "playfetch" and "pull" in command and "-out" in command:
            return Path(command[command.index("-out") + 1])
        if kind == "apkeep" and "-a" in command and command:
            return Path(command[-1])
        if kind == "gplaydl" and "download" in command and "-o" in command:
            return Path(command[command.index("-o") + 1])
    except (IndexError, ValueError):
        return None
    return None


def _progress_snapshot(root: Path) -> tuple[int, int, int]:
    """Return a cheap payload progress fingerprint for one download tree."""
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


def _stop_process(process: subprocess.Popen[str]) -> None:
    """Terminate one stalled client without leaving it running in the job."""
    if process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=5)


def _run_transfer(
    command: list[str],
    *,
    progress_dir: Path,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run a transfer while watching real payload progress instead of elapsed time.

    Before payload files appear, a bounded startup window prevents an auth or
    request loop from hanging forever. Once any payload exists, every file-size,
    file-count, or mtime change resets the idle timer. There is deliberately no
    fixed total transfer deadline; a slow but continuously progressing APK is
    allowed to finish. The workflow job timeout remains the outer safety net.

    One absolute bound does apply: when a download run budget is active
    (``src/run_budget.py``, anchored by the download entry point), an
    exhausted budget stops the transfer like any other chain -- without
    it, a trickling Play transfer was the one path that could consume
    the entire job while every sibling path was budget-bound (C1-03
    leg 3). With no run budget active the behaviour above is unchanged.
    """
    kind = _command_kind(command)
    start_timeout = _env_seconds(
        "GPLAY_TRANSFER_START_TIMEOUT_SECONDS", _TRANSFER_START_TIMEOUT_SECONDS
    )
    idle_timeout = _env_seconds(
        "GPLAY_TRANSFER_IDLE_TIMEOUT_SECONDS", _TRANSFER_IDLE_TIMEOUT_SECONDS
    )
    process = subprocess.Popen(
        command,
        cwd=cwd,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
    )
    output_lines: list[str] = []

    def _drain_output() -> None:
        stream = process.stdout
        if stream is None:
            return
        for line in stream:
            output_lines.append(line)

    reader = threading.Thread(target=_drain_output, daemon=True)
    reader.start()

    started_at = time.monotonic()
    last_payload_progress = started_at
    snapshot = _progress_snapshot(progress_dir)
    payload_started = snapshot[0] > 0 or snapshot[1] > 0

    try:
        while process.poll() is None:
            time.sleep(_TRANSFER_POLL_SECONDS)
            now = time.monotonic()
            current = _progress_snapshot(progress_dir)
            if current != snapshot:
                last_payload_progress = now
                payload_started = payload_started or current[0] > 0 or current[1] > 0
                logging.info(
                    "📥 %s payload progress: files=%d bytes=%d",
                    kind,
                    current[0],
                    current[1],
                )
                snapshot = current

            remaining = run_budget.run_remaining()
            if remaining is not None and remaining <= 0:
                _stop_process(process)
                raise GooglePlayTimeout(
                    f"{kind} transfer aborted: download run budget exhausted"
                )
            if not payload_started and now - started_at >= start_timeout:
                _stop_process(process)
                raise GooglePlayTimeout(
                    f"{kind} produced no download payload for {start_timeout:.0f}s"
                )
            if payload_started and now - last_payload_progress >= idle_timeout:
                _stop_process(process)
                raise GooglePlayTimeout(
                    f"{kind} download stalled with no payload progress for {idle_timeout:.0f}s"
                )
    finally:
        reader.join(timeout=2)
        if process.stdout is not None:
            process.stdout.close()

    return subprocess.CompletedProcess(
        command,
        process.returncode if process.returncode is not None else -1,
        "".join(output_lines),
    )


def _run(
    command: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run one upstream client with the appropriate liveness policy."""
    progress_dir = _transfer_progress_dir(command)
    if progress_dir is not None:
        return _run_transfer(command, progress_dir=progress_dir, cwd=cwd, env=env)

    timeout = _command_timeout(command)
    try:
        return subprocess.run(
            command,
            cwd=cwd,
            env=env,
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as error:
        kind = _command_kind(command)
        raise GooglePlayTimeout(
            f"{kind} command produced no result within {timeout:.0f}s"
        ) from error


def _package_apks(apk_files: list[Path], package: str, output_dir: Path) -> Path:
    """Return one patcher-compatible input containing all Play-delivered APKs.

    Split containers are deterministic: identical APK payloads create identical
    outer bytes and SHA-256 hashes across runners. This is important for both
    the durable APK cache and VirusTotal hash lookup reuse.
    """
    if not apk_files:
        raise IOError(f"Google Play produced no APK files for {package}")
    if len(apk_files) == 1:
        target = output_dir / f"{package}-google-play.apk"
        shutil.copy2(apk_files[0], target)
        return target

    used: set[str] = set()
    entries: list[tuple[str, Path]] = []
    for index, source in enumerate(sorted(apk_files, key=lambda item: item.name)):
        name = source.name
        if name in used:
            name = f"split-{index}-{name}"
        used.add(name)
        entries.append((name, source))
    return archive_stability.write_files(
        output_dir / f"{package}-google-play.apks",
        entries,
    )



# HQ-H-02: callers speak Android ABI vocabulary ("arm64-v8a"), but the
# gplaydl CLI rejects anything outside its own arch vocabulary
# ("Unknown architecture: arm64-v8a"). Conversion happens here, at the
# aurora boundary, so every gplaydl-bound path is covered at once.
_GPLAYDL_ARCH_BY_ABI = {
    "arm64-v8a": "arm64",
    "armeabi-v7a": "armv7",
    "armeabi": "armv7",
    "arm64": "arm64",
    "armv7": "armv7",
    "x86": "x86",
    "x86_64": "x86_64",
    "tv": "tv",
    "wear": "wear",
}


def _gplaydl_arch(arch: str | None) -> str:
    """Convert an Android ABI name (or comma list) to gplaydl's vocabulary."""
    if not arch:
        return ""
    return ",".join(
        _GPLAYDL_ARCH_BY_ABI.get(token.strip(), token.strip())
        for token in arch.split(",")
        if token.strip()
    )


def _linked_account_configured() -> bool:
    return bool(os.getenv("GPLAYDL_API_KEY", "").strip())


def _require_linked_account() -> None:
    if not _linked_account_configured():
        raise RuntimeError(
            "GPLAYDL_API_KEY is required for Google Play downloads; "
            "anonymous Google Play downloads are disabled"
        )


class DispenserAccountNotRegisteredError(RuntimeError):
    """The dispenser refuses the account: it is not registered there.

    The upstream gplaydl CLI asks its dispenser for an auth token
    (``POST /api/auth``); the dispenser answers HTTP 404 with "that
    email is not one of your registered accounts" when the account
    behind ``GPLAY_EMAIL`` was never enrolled with that dispenser
    service.  With no dispenser URL configured the CLI talks to the
    public ``dispenser.gplaydl.com`` — the workflow passes
    ``vars.AURORA_DISPENSER_URL``, which is currently unset, so the
    public service is the one refusing.  This is a configuration
    problem, not a transient failure: retrying cannot succeed, so
    once it is seen the fast path stays disabled for the rest of the
    process instead of burning the same refusal for every app.
    """


_UNREGISTERED_ACCOUNT_MARKER = "not one of your registered accounts"

_fast_gplaydl_registration_error: DispenserAccountNotRegisteredError | None = None


def _registration_error() -> DispenserAccountNotRegisteredError:
    global _fast_gplaydl_registration_error
    error = DispenserAccountNotRegisteredError(
        "fast gplaydl path is unusable: the dispenser refused the "
        "Google Play account (HTTP 404 from /api/auth: the email is "
        "not one of the dispenser's registered accounts). The account "
        "behind GPLAY_EMAIL is not registered with the dispenser "
        "service the gplaydl CLI talks to (the public "
        "dispenser.gplaydl.com when no dispenser URL is configured; "
        "the workflow passes vars.AURORA_DISPENSER_URL, which is "
        "currently unset). Fix the configuration: register the "
        "account with that dispenser service, or set "
        "AURORA_DISPENSER_URL to a dispenser where the account is "
        "registered. Until then the remaining Google Play paths "
        "(playfetch, apkeep, fresh-profile local dispenser) are "
        "unaffected because they do not use that registry."
    )
    _fast_gplaydl_registration_error = error
    return error


def _linked_gplaydl_command(
    executable: str,
    package: str,
    downloads: Path,
    version_code: str | None,
    *,
    profile_retry: bool = False,
    arch: str | None = None,
) -> list[str]:
    prefix = (
        [sys.executable, "-m", "src.gplaydl_profile_retry"]
        if profile_retry
        else [executable]
    )
    # RC-A A5-P2: the arch used to come only from the process-wide
    # GPLAYDL_ARCH env (default arm64), so v7a/TV apps downloaded the
    # wrong build and failed the ABI check — and google-play-only v7a/TV
    # apps could never succeed. A per-download arch now wins over the
    # env default; callers supply Android ABI names, converted to
    # gplaydl's vocabulary by _gplaydl_arch (HQ-H-02).
    effective_arch = _gplaydl_arch(arch) or _gplaydl_arch(
        os.getenv("GPLAYDL_ARCH", "arm64")
    ) or "arm64"
    command = prefix + [
        "download",
        package,
        "-o",
        str(downloads.resolve()),
        "-a",
        effective_arch,
        "-l",
        os.getenv("GPLAYDL_LOCALES", DEFAULT_GPLAYDL_LOCALES),
    ]
    configured_dispenser = os.getenv("GPLAYDL_DISPENSER_URL", "").strip()
    if configured_dispenser:
        command.extend(["--dispenser", configured_dispenser])
    configured_email = (
        os.getenv("GPLAYDL_EMAIL", "").strip()
        or os.getenv("GPLAY_EMAIL", "").strip()
    )
    if configured_email:
        command.extend(["--email", configured_email])
    if version_code:
        command.extend(["-v", version_code])
    return command


def _gplaydl_target_suffix(candidate: VersionCandidate | None) -> str:
    """Describe what one gplaydl invocation will ask Google Play for.

    Every gplaydl start log carries this suffix so a run can never look like
    an exact-version request when it was not one: without a versionCode,
    gplaydl silently falls back to the current Play release.
    """
    if candidate is None:
        return " current release (no version candidate; no exact version requested)"
    if candidate.code:
        return f" exact-versionCode={candidate.code} ({candidate.name})"
    return (
        f" current release (candidate {candidate.name} has no versionCode; "
        "Google Play cannot be asked for this exact version)"
    )


# gplaydl's output vocabulary: the base APK and its config/split
# APKs. A reused downloads directory can still hold APKs from earlier
# attempts or unrelated tools; sweeping every *.apk into the package
# (RC-D C6) ships foreign payloads as this app's download, so only
# files matching the vocabulary gplaydl itself produces are collected.
_GPLAYDL_OUTPUT_TOKENS = frozenset({"base", "config", "split"})


def _is_gplaydl_output(path: Path, package: str = "") -> bool:
    tokens = re.split(r"[^a-z0-9]+", path.stem.lower())
    if any(token in _GPLAYDL_OUTPUT_TOKENS for token in tokens):
        return True
    # gplaydl also names payloads after the package itself
    # (``<package>-<code>.apk`` base, ``<package>-<code>-chrome.apk``
    # feature module); the token-only filter silently dropped those,
    # packaging split sets with no base module (2026-12-11).
    return bool(package) and path.stem.lower().startswith(package.lower())


def _require_intact_apk(path: Path, package: str) -> None:
    """Reject a payload that claims to be a ZIP/APK but is incomplete.

    A tool that exits 0 after a truncated write leaves a file that
    starts with the ZIP magic yet has no readable archive structure;
    size > 0 alone accepted it as a successful download (RC-D C6).
    Payloads not claiming ZIP form at all are left to the caller's
    downstream identity validation, as before.
    """
    try:
        with path.open("rb") as handle:
            magic = handle.read(4)
    except OSError as error:
        raise IOError(f"gplaydl output for {package} is unreadable: {path}") from error
    if magic[:2] == b"PK" and not zipfile.is_zipfile(path):
        raise IOError(
            f"gplaydl output for {package} is truncated or corrupt: "
            f"{path.name} is not a complete APK archive"
        )


def _collect_linked_download(
    downloads: Path,
    package: str,
    output_dir: Path,
    result: subprocess.CompletedProcess[str],
) -> Path:
    apk_files = [
        path
        for path in downloads.rglob("*.apk")
        if path.is_file() and path.stat().st_size > 0 and _is_gplaydl_output(path, package)
    ]
    if not apk_files:
        tail = "\n".join((result.stdout or "").splitlines()[-20:])
        raise IOError(
            f"linked gplaydl produced no APK files for {package}"
            + (f": {tail}" if tail else "")
        )
    for path in apk_files:
        _require_intact_apk(path, package)
    logging.info(
        "gplaydl collected %d APK file(s) for %s: %s",
        len(apk_files),
        package,
        ", ".join(sorted(path.name for path in apk_files)),
    )
    return _package_apks(apk_files, package, output_dir)


def _secret_safe_text(text: str) -> str:
    safe = text or ""
    for name in (
        "GPLAY_AAS_TOKEN",
        "GPLAY_AUTH_TOKEN",
        "GPLAYDL_API_KEY",
        "GPLAY_EMAIL",
        "GPLAYDL_EMAIL",
    ):
        value = os.getenv(name, "").strip()
        if value:
            safe = safe.replace(value, f"[redacted-{name.lower()}]")
    safe = re.sub(r"aas_et/[A-Za-z0-9_./+=-]+", "[redacted-aas-token]", safe)
    safe = re.sub(r"ya29\.[A-Za-z0-9_./+=-]+", "[redacted-auth-token]", safe)
    safe = re.sub(r"(?i)(email=)[^&\s\"']+", r"\1[redacted-email]", safe)
    return safe


def _write_apkeep_ini(path: Path, email: str, aas_token: str) -> None:
    if any(char in email or char in aas_token for char in "\r\n"):
        raise RuntimeError("Google Play credentials contain an invalid newline")
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(f"[google]\nemail = {email}\naas_token = {aas_token}\n")
    except Exception:
        path.unlink(missing_ok=True)
        raise
    if os.name != "nt" and stat.S_IMODE(path.stat().st_mode) != 0o600:
        path.unlink(missing_ok=True)
        raise RuntimeError("apkeep credential file is not owner-only")


def _write_playfetch_credentials(path: Path, email: str, aas_token: str) -> None:
    if any(char in email or char in aas_token for char in "\r\n"):
        raise RuntimeError("Google Play credentials contain an invalid newline")
    payload = {
        "version": 2,
        "default": "ci",
        "accounts": [
            {
                "name": "ci",
                "email": email,
                "aas_token": aas_token,
                "region": "JP",
                "added_at": "0001-01-01T00:00:00Z",
            }
        ],
    }
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as handle:
            json.dump(payload, handle, ensure_ascii=True, separators=(",", ":"))
            handle.write("\n")
    except Exception:
        path.unlink(missing_ok=True)
        raise
    if os.name != "nt" and stat.S_IMODE(path.stat().st_mode) != 0o600:
        path.unlink(missing_ok=True)
        raise RuntimeError("playfetch credential file is not owner-only")


def _verified_playfetch_files(manifest_path: Path, package: str) -> list[Path]:
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise RuntimeError(f"playfetch produced an invalid manifest: {error}") from error
    if not isinstance(manifest, dict):
        raise RuntimeError("playfetch manifest root must be a JSON object")
    source = manifest.get("source") or {}
    app = manifest.get("app") or {}
    records = manifest.get("files")
    if not isinstance(source, dict) or source.get("kind") != "google-play":
        raise RuntimeError("playfetch manifest does not identify Google Play as its source")
    if not isinstance(app, dict) or app.get("package") != package:
        raise RuntimeError(
            "playfetch manifest package mismatch: "
            f"expected {package}, found {app.get('package') if isinstance(app, dict) else 'unknown'}"
        )
    if not isinstance(records, list) or not records:
        raise RuntimeError("playfetch manifest contains no downloaded files")

    root = manifest_path.parent.resolve()
    apk_files: list[Path] = []
    for record in records:
        name = record.get("name") if isinstance(record, dict) else None
        if not name or not name.endswith(".apk") or not record.get("verified"):
            raise RuntimeError("playfetch did not verify every APK against a Play-published digest")
        path = (root / name).resolve()
        try:
            path.relative_to(root)
        except ValueError as error:
            raise RuntimeError("playfetch manifest contains an unsafe file path") from error
        if not path.is_file() or path.stat().st_size != record.get("size"):
            raise RuntimeError(f"playfetch output size mismatch for {name}")
        local_hashes = record.get("local") or {}
        if not isinstance(local_hashes, dict):
            raise RuntimeError(f"playfetch manifest has invalid local hashes for {name}")
        sha256_digest = hashlib.sha256()
        sha1_digest = hashlib.sha1(usedforsecurity=False)
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                sha256_digest.update(chunk)
                sha1_digest.update(chunk)
        actual_sha256 = sha256_digest.hexdigest()
        actual_sha1 = sha1_digest.hexdigest()
        local_sha256 = (local_hashes.get("sha256") or "").lower()
        play_sha256 = (record.get("play_sha256") or "").lower()
        play_sha1 = (record.get("play_sha1") or "").lower()
        if not local_sha256 or actual_sha256 != local_sha256:
            raise RuntimeError(f"playfetch output SHA256 mismatch for {name}")
        if not play_sha256 and not play_sha1:
            raise RuntimeError(f"Google Play published no digest for {name}")
        if play_sha256 and actual_sha256 != play_sha256:
            raise RuntimeError(f"Google Play SHA256 mismatch for {name}")
        if play_sha1 and actual_sha1 != play_sha1:
            raise RuntimeError(f"Google Play SHA1 mismatch for {name}")
        apk_files.append(path)
    return apk_files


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


def _download_with_playfetch_google_play(
    package: str,
    output_dir: Path,
    *,
    expected_signing_cert_sha256: str | Collection[str] | None = None,
) -> Path:
    executable = shutil.which(OFFICIAL_PLAYFETCH_COMMAND)
    if not executable:
        raise FileNotFoundError(f"playfetch {_supported_tool_version('playfetch')} is required for Google Play")
    email = os.getenv("GPLAY_EMAIL", "").strip()
    aas_token = os.getenv("GPLAY_AAS_TOKEN", "").strip()
    if not email or not aas_token:
        raise RuntimeError("playfetch requires GPLAY_EMAIL and GPLAY_AAS_TOKEN")
    if not aas_token.startswith("aas_et/"):
        raise RuntimeError("GPLAY_AAS_TOKEN does not look like an AAS token")

    env = os.environ.copy()
    for name in (
        "GPLAY_EMAIL", "GPLAYDL_EMAIL", "GPLAY_AAS_TOKEN", "GPLAY_AUTH_TOKEN",
        "GPLAYDL_API_KEY", "PLAYFETCH_CREDENTIALS",
    ):
        env.pop(name, None)
    version_result = _run([executable, "version"], env=env)
    version_output = " ".join((version_result.stdout or "").split())
    if version_result.returncode != 0 or version_output != f"playfetch {_supported_tool_version('playfetch')}":
        raise RuntimeError(
            "Google Play download requires exactly playfetch "
            f"{_supported_tool_version('playfetch')}, found {version_output or 'unknown'}"
        )

    with tempfile.TemporaryDirectory(prefix="playfetch-google-play-", dir=output_dir) as tmp:
        root = Path(tmp)
        credentials = root / "credentials.json"
        session = root / "session.json"
        downloads = root / "downloads"
        downloads.mkdir()
        _write_playfetch_credentials(credentials, email, aas_token)
        command = [
            executable, "pull", package, "-out", str(downloads), "-mode", "split",
            "-profile", "px_9a", "-locale", "ja_JP", "-tz", "Asia/Tokyo",
            "-session", str(session), "-refresh", "-credentials", str(credentials),
            "-account", "ci",
        ]
        logging.info(
            "🔐 Downloading current release through playfetch Google Play: "
            "package=%s device=px_9a locale=ja_JP timezone=Asia/Tokyo",
            package,
        )
        result = _run(command, env=env)
        if result.returncode != 0:
            tail = "\n".join((result.stdout or "").splitlines()[-40:])
            raise RuntimeError(
                "playfetch Google Play download failed: "
                f"{_secret_safe_text(tail).strip() or 'no diagnostic output'}"
            )
        apk_files = _verified_playfetch_files(downloads / "manifest.json", package)
        packaged = _package_apks(apk_files, package, output_dir)
        # W1-08: signer pin kwargs are only passed when a pin is set, so
        # unpinned apps keep the historical call shape.
        signer_kwargs = (
            {"expected_signing_cert_sha256": expected_signing_cert_sha256}
            if expected_signing_cert_sha256
            else {}
        )
        try:
            identity = apk_identity.validate_identity(
                packaged,
                package,
                None,
                # HQ #8 unpinned minimum, and the P-05 observation
                # check needs require_signer to run at all.
                require_signer=True,
                **signer_kwargs,
                **_signer_observation_kwargs(
                    providers.app_name_for_package(package), "google-play"
                ),
            )
        except Exception:
            packaged.unlink(missing_ok=True)
            raise
        logging.info(
            "✅ playfetch Google Play hashes and manifest verified: package=%s "
            "versionName=%s versionCode=%s files=%d",
            identity.package_name,
            identity.version_name or "unknown",
            identity.version_code or "unknown",
            len(apk_files),
        )
        return packaged


def _download_with_apkeep_google_play(
    package: str,
    output_dir: Path,
    *,
    expected_signing_cert_sha256: str | Collection[str] | None = None,
) -> Path:
    executable = shutil.which(OFFICIAL_APKEEP_COMMAND)
    if not executable:
        raise FileNotFoundError(
            f"apkeep {_supported_tool_version('apkeep')} is required for Google Play fallback"
        )
    env = os.environ.copy()
    for name in (
        "GPLAY_EMAIL", "GPLAYDL_EMAIL", "GPLAY_AAS_TOKEN", "GPLAY_AUTH_TOKEN", "GPLAYDL_API_KEY",
    ):
        env.pop(name, None)
    version_result = _run([executable, "--version"], env=env)
    version_output = " ".join((version_result.stdout or "").split())
    if version_result.returncode != 0 or version_output != f"apkeep {_supported_tool_version('apkeep')}":
        raise RuntimeError(
            "apkeep Google Play fallback requires exactly "
            f"{_supported_tool_version('apkeep')}, found {version_output or 'unknown'}"
        )
    email = os.getenv("GPLAY_EMAIL", "").strip()
    aas_token = os.getenv("GPLAY_AAS_TOKEN", "").strip()
    if not email or not aas_token:
        raise RuntimeError("apkeep Google Play fallback requires GPLAY_EMAIL and GPLAY_AAS_TOKEN")
    if not aas_token.startswith("aas_et/"):
        raise RuntimeError("GPLAY_AAS_TOKEN does not look like an AAS token")

    with tempfile.TemporaryDirectory(prefix="apkeep-google-play-", dir=output_dir) as tmp:
        root = Path(tmp)
        config = root / "apkeep.ini"
        downloads = root / "downloads"
        downloads.mkdir()
        _write_apkeep_ini(config, email, aas_token)
        command = [
            executable, "-a", package, "-d", "google-play", "-o",
            APKEEP_GOOGLE_PLAY_OPTIONS, "-i", str(config), str(downloads),
        ]
        logging.info(
            "🔐 Downloading current release through apkeep Google Play: package=%s "
            "device=px_9a locale=ja_JP timezone=Asia/Tokyo splits=true",
            package,
        )
        result = _run(command, env=env)
        apk_files = [
            path for path in downloads.rglob("*.apk")
            if path.is_file() and path.stat().st_size > 0
        ]
        if result.returncode != 0 or not apk_files:
            tail = "\n".join((result.stdout or "").splitlines()[-30:])
            detail = _secret_safe_text(tail).strip() or "no APK output"
            raise RuntimeError(f"apkeep Google Play fallback produced no usable APKs: {detail}")
        packaged = _package_apks(apk_files, package, output_dir)
        signer_kwargs = (
            {"expected_signing_cert_sha256": expected_signing_cert_sha256}
            if expected_signing_cert_sha256
            else {}
        )
        try:
            identity = apk_identity.validate_identity(
                packaged,
                package,
                None,
                # HQ #8 unpinned minimum, and the P-05 observation
                # check needs require_signer to run at all.
                require_signer=True,
                **signer_kwargs,
                **_signer_observation_kwargs(
                    providers.app_name_for_package(package), "google-play"
                ),
            )
        except Exception:
            packaged.unlink(missing_ok=True)
            raise
        logging.info(
            "✅ apkeep Google Play manifest verified: package=%s versionName=%s versionCode=%s",
            identity.package_name,
            identity.version_name or "unknown",
            identity.version_code or "unknown",
        )
        return packaged


def _download_with_fast_gplaydl(
    package: str,
    candidate: VersionCandidate | None,
    output_dir: Path,
    arch: str | None = None,
) -> Path:
    """Try the configured gplaydl account without bootstrapping local services."""
    _require_linked_account()
    if _fast_gplaydl_registration_error is not None:
        # The dispenser already refused this account once in this
        # process; the refusal is a configuration state, so do not
        # spend another CLI run re-discovering it for every app.
        raise _fast_gplaydl_registration_error
    executable = shutil.which(OFFICIAL_GPLAYDL_COMMAND)
    if not executable:
        raise FileNotFoundError(
            "GPLAYDL_API_KEY is configured but the upstream gplaydl CLI is not installed"
        )
    with tempfile.TemporaryDirectory(prefix="fast-gplaydl-", dir=output_dir) as tmp:
        downloads = Path(tmp) / "downloads"
        downloads.mkdir()
        exact_code = str(candidate.code) if candidate and candidate.code else None
        command = _linked_gplaydl_command(
            executable,
            package,
            downloads,
            exact_code,
            profile_retry=True,
            arch=arch,
        )
        logging.info(
            "🔐 Trying fast gplaydl Google Play path: package=%s%s",
            package,
            _gplaydl_target_suffix(candidate),
        )
        result = _run(command)
        if result.returncode == 0:
            return _collect_linked_download(downloads, package, output_dir, result)
        if _UNREGISTERED_ACCOUNT_MARKER in (result.stdout or "").lower():
            raise _registration_error()
        tail = "\n".join((result.stdout or "").splitlines()[-20:])
        raise RuntimeError(
            "fast gplaydl exited non-zero: "
            f"{_secret_safe_text(tail).strip() or 'no diagnostic output'}"
        )


def _download_with_linked_gplaydl(
    package: str,
    candidate: VersionCandidate | None,
    output_dir: Path,
    arch: str | None = None,
) -> Path:
    """Expensive last-resort gplaydl path with a fresh local JP dispenser."""
    local_gplaydl_dispenser.ensure_running()
    _require_linked_account()
    executable = shutil.which(OFFICIAL_GPLAYDL_COMMAND)
    if not executable:
        raise FileNotFoundError(
            "GPLAYDL_API_KEY is configured but the upstream gplaydl CLI is not installed"
        )
    with tempfile.TemporaryDirectory(prefix="linked-google-play-", dir=output_dir) as tmp:
        downloads = Path(tmp) / "downloads"
        downloads.mkdir()
        exact_code = str(candidate.code) if candidate and candidate.code else None
        command = _linked_gplaydl_command(
            executable, package, downloads, exact_code, profile_retry=True, arch=arch
        )
        logging.info(
            "🔐 Retrying Google Play with a fresh local JP device profile: package=%s%s",
            package,
            _gplaydl_target_suffix(candidate),
        )
        result = _run(command)
        if result.returncode == 0:
            return _collect_linked_download(downloads, package, output_dir, result)
        tail = "\n".join((result.stdout or "").splitlines()[-20:])
        raise RuntimeError(
            "fresh-profile gplaydl exited non-zero: "
            f"{_secret_safe_text(tail).strip() or 'no diagnostic output'}"
        )


def _validate_current_fallback(
    path: Path,
    package: str,
    candidate: VersionCandidate,
    label: str,
    *,
    expected_signing_cert_sha256: str | Collection[str] | None = None,
) -> Path:
    signer_kwargs = (
        {"expected_signing_cert_sha256": expected_signing_cert_sha256}
        if expected_signing_cert_sha256
        else {}
    )
    try:
        # HQ #7/#8: the requested candidate is an explicit version --
        # gate strictly (name AND resolved code; a code-less candidate
        # stops here rather than passing on the name alone), and
        # unpinned apps must carry a valid uniform signer set.
        identity = apk_identity.validate_identity(
            path,
            package,
            candidate,
            strict_version=True,
            require_signer=True,
            **signer_kwargs,
            **_signer_observation_kwargs(
                providers.app_name_for_package(package), "google-play"
            ),
        )
    except Exception:
        path.unlink(missing_ok=True)
        raise
    logging.info(
        "✅ %s current Play release exactly matches requested candidate: "
        "package=%s versionName=%s versionCode=%s",
        label,
        identity.package_name,
        identity.version_name,
        identity.version_code or "unknown",
    )
    return path


def _verify_signer_pin(path: Path, expected_signing_cert_sha256: str | Collection[str] | None) -> Path:
    """Verify ONLY the signer certificate of a downloaded file.

    Audit M-3: the exact-code gplaydl legs returned their results
    without consulting the metadata signer pin at all.  Full identity
    validation of those legs already happens in the production
    caller (scripts/download_apks.py re-validates name/code), so this
    leg-level check is scoped to the one thing that was dropped:
    the signing certificate.  No pin configured -> no-op.
    """
    if not expected_signing_cert_sha256:
        return path
    try:
        apk_identity.verify_signing_cert(path, expected_signing_cert_sha256)
    except Exception:
        path.unlink(missing_ok=True)
        raise
    return path


def download_candidate(
    package: str,
    candidate: VersionCandidate | None,
    output_dir: Path | None = None,
    *,
    arch: str | None = None,
    expected_signing_cert_sha256: str | Collection[str] | None = None,
) -> Path:
    """Download ``candidate`` from Google Play.

    ``arch`` (RC-A A5-P2) is the per-app target arch; callers pass
    Android ABI names ("arm64-v8a", "armeabi-v7a", ...), converted to
    gplaydl's vocabulary at this boundary (HQ-H-02). When given it
    overrides the process-wide GPLAYDL_ARCH default on the gplaydl
    paths — v7a/TV apps otherwise fetch the arm64 build.
    """
    if not google_play_enabled(package):
        raise GooglePlayDisabled(
            f"Google Play is disabled by repository policy for {package}; use GitHub"
        )
    arch = _gplaydl_arch(arch) or None

    resolution_failed = False
    try:
        play_candidate = play_version_resolver.resolve_candidate(package, candidate)
    except play_version_resolver.VersionCodeResolutionError as error:
        logging.warning(
            "⚠️  Could not dynamically resolve versionCode for %s %s: %s; "
            "attempting Google Play current release probe with identity verification",
            package,
            candidate.describe() if candidate else "unknown",
            error,
        )
        play_candidate = candidate
        resolution_failed = True

    if play_candidate is not None and not play_candidate.code:
        reason = (
            "dynamic versionCode resolution failed (see warning above)"
            if resolution_failed
            else "the candidate itself carries no versionCode"
        )
        logging.warning(
            "⚠️  No versionCode available for %s candidate %s: %s. "
            "Google Play cannot be asked for this exact version; every Play "
            "path below fetches the current release only and relies on "
            "manifest identity verification to reject a mismatch.",
            package,
            play_candidate.name,
            reason,
        )

    # Current-release probe gate (metadata only, no APK bytes). Every
    # Play path that cannot request an exact versionCode fetches the
    # *current* release; when verified store metadata proves the current
    # release is a different one, those paths are skipped outright
    # instead of downloading hundreds of MB that identity validation
    # would reject. The gate previously lived only in the probe branch
    # below and only after a resolution failure, so the fast path's
    # current-release fetch was never gated, and a candidate that simply
    # carried no code bypassed it too. Only a *verified* identity
    # blocks: estimated (name-only, web-sourced) metadata is logged and
    # the download proceeds, with post-download identity validation
    # remaining authoritative.
    current_probe_block_reason: RuntimeError | None = None
    if play_candidate is not None and not play_candidate.code:
        try:
            detailed = google_play_metadata.current_release_identity_detailed(package)
        except Exception as error:
            logging.warning(
                "⚠️  Google Play current-release metadata lookup failed for %s: %s; "
                "current-release paths will rely on post-download identity validation",
                package,
                _secret_safe_text(str(error)),
            )
            detailed = None
        if detailed is not None and detailed.identity is not None:
            current = detailed.identity
            if detailed.verified and not play_candidate.matches(
                current.name, current.code
            ):
                current_probe_block_reason = RuntimeError(
                    "current Google Play release "
                    f"{current.describe()} does not match requested "
                    f"{play_candidate.describe()}; skipping current-release probe"
                )
            else:
                logging.info(
                    "Google Play current release metadata for %s: %s "
                    "(confidence: %s)",
                    package,
                    current.describe(),
                    detailed.confidence,
                )

    output_dir = output_dir or Path(".")
    output_dir.mkdir(parents=True, exist_ok=True)
    errors: list[tuple[str, Exception]] = []
    # W1-08: thread the metadata signer pin into every Play leg's
    # identity validation; empty when unpinned (historical call shape).
    signer_options = (
        {"expected_signing_cert_sha256": expected_signing_cert_sha256}
        if expected_signing_cert_sha256
        else {}
    )
    gate_options = signer_options

    try:
        if current_probe_block_reason is not None:
            raise current_probe_block_reason
        fast_result = _download_with_fast_gplaydl(
            package, play_candidate, output_dir, arch=arch
        )
        if play_candidate is not None and not play_candidate.code:
            return _validate_current_fallback(
                fast_result,
                package,
                play_candidate,
                "fast-gplaydl",
                **gate_options,
            )
        # Audit M-3: exact-code results bypass _validate_current_
        # fallback (identity is re-validated by the caller), but the
        # signer pin must still be consulted on this leg.
        return _verify_signer_pin(fast_result, expected_signing_cert_sha256)
    except Exception as error:
        errors.append(("gplaydl", error))
        logging.warning(
            "⚠️  Fast gplaydl failed for %s: %s; trying playfetch",
            package,
            _secret_safe_text(str(error)),
        )

    if play_candidate is None:
        try:
            return _download_with_playfetch_google_play(
                package, output_dir, **gate_options
            )
        except Exception as error:
            errors.append(("playfetch", error))
            logging.warning(
                "⚠️  playfetch failed for %s: %s; trying apkeep",
                package,
                _secret_safe_text(str(error)),
            )
        try:
            return _download_with_apkeep_google_play(
                package, output_dir, **gate_options
            )
        except Exception as error:
            errors.append(("apkeep", error))
            logging.warning(
                "⚠️  apkeep failed for %s: %s; trying fresh-profile gplaydl safety net",
                package,
                _secret_safe_text(str(error)),
            )
        try:
            linked_result = _download_with_linked_gplaydl(
                package, None, output_dir, arch=arch
            )
            # Audit A-M24-R: this current-release leg previously
            # returned its bytes with no signer-pin check anywhere —
            # playfetch/apkeep enforce the pin inside their own
            # validate_identity calls, and the candidate branches
            # above route through _validate_current_fallback /
            # _verify_signer_pin, but the no-candidate linked leg did
            # neither.  Verify the pin here so every Play leg in this
            # function is pinned when a pin is configured.
            return _verify_signer_pin(linked_result, expected_signing_cert_sha256)
        except Exception as error:
            errors.append(("fresh-profile-gplaydl", error))
    else:
        # When the exact versionCode could not be resolved, the playfetch and
        # apkeep probes below can only fetch the *current* Play release and
        # would download hundreds of MB before identity validation rejects a
        # mismatch. Consult the current-release metadata first (no APK bytes
        # are transferred): if Play's current identity definitively differs
        # from the requested candidate, skip both probes and move on. When
        # the metadata lookup itself is unavailable, fall through to the
        # historical probe behaviour.
        probes_blocked = False
        if current_probe_block_reason is not None:
            # The shared gate above already proved (verified metadata)
            # that Play's current release is not the requested one.
            probes_blocked = True
            errors.append(("playfetch-current-probe", current_probe_block_reason))
            errors.append(("apkeep-current-probe", current_probe_block_reason))
            logging.warning(
                "⚠️  Skipping playfetch/apkeep current-release probes for %s: %s",
                package,
                current_probe_block_reason,
            )
        if not probes_blocked:
            try:
                current = _download_with_playfetch_google_play(
                    package, output_dir, **gate_options
                )
                return _validate_current_fallback(
                    current,
                    package,
                    play_candidate,
                    "playfetch",
                    **gate_options,
                )
            except Exception as error:
                errors.append(("playfetch-current-probe", error))
                logging.warning(
                    "⚠️  playfetch current release did not satisfy exact %s for %s; trying apkeep",
                    play_candidate.describe(),
                    package,
                )
            try:
                current = _download_with_apkeep_google_play(
                    package, output_dir, **gate_options
                )
                return _validate_current_fallback(
                    current,
                    package,
                    play_candidate,
                    "apkeep",
                    **gate_options,
                )
            except Exception as error:
                errors.append(("apkeep-current-probe", error))
        try:
            linked_result = _download_with_linked_gplaydl(
                package, play_candidate, output_dir, arch=arch
            )
            if play_candidate is not None and not play_candidate.code:
                return _validate_current_fallback(
                    linked_result,
                    package,
                    play_candidate,
                    "linked-gplaydl",
                    **gate_options,
                )
            # Audit M-3: see the fast leg — signer pin check for the
            # exact-code branch.
            return _verify_signer_pin(
                linked_result, expected_signing_cert_sha256
            )
        except Exception as error:
            errors.append(("fresh-profile-gplaydl", error))

    detail = "; ".join(
        f"{name}: {_secret_safe_text(str(error))}" for name, error in errors
    )
    raise RuntimeError(f"all Google Play download paths failed. {detail}")


def download_current(
    package: str,
    output_dir: Path | None = None,
    *,
    arch: str | None = None,
    expected_signing_cert_sha256: str | Collection[str] | None = None,
) -> Path:
    # AO2-X-05: same per-app arch threading as download_candidate.
    # Audit M-3: forward the signer pin as well — this entry point
    # previously could never enforce one.
    return download_candidate(
        package,
        None,
        output_dir,
        arch=arch,
        expected_signing_cert_sha256=expected_signing_cert_sha256,
    )
