import ipaddress
import re
import logging
import os
import signal
import random
import shutil
import threading
import time
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Callable, List, Optional
# ``gh`` (PyGithub client) is resolved lazily via module __getattr__
# below: importing src.utils must not require PyGithub, because
# src/__init__ installs the gboard adapter (which imports this
# module) even in no-dependency jobs such as create-release.
from sys import exit
import subprocess
from pathlib import Path
from urllib.parse import urlparse, unquote, parse_qs, urlsplit
from src.versioning import VersionCandidate, candidate_order_key, parse_candidates
from src import cli_launch, console_output


def __getattr__(name: str):
    if name == "gh":
        from src import gh as _gh

        globals()["gh"] = _gh
        return _gh
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


RETRYABLE_HTTP_STATUSES = frozenset({403, 408, 425, 429, 500, 502, 503, 504})
_BLOCKED_HOSTS: set[str] = set()


class BotProtectionError(RuntimeError):
    """A host returned an interactive anti-bot page instead of the resource."""


class RateLimitError(BotProtectionError):
    """The host rate-limited the request (HTTP 403/429 with limit signals).

    A subclass of :class:`BotProtectionError` so existing provider
    failover (which treats that error as "this provider cannot serve
    us now; move on") keeps working unchanged, while callers can
    still distinguish throttling from an interactive bot challenge.
    Carries the server-provided ``retry_after`` delay (seconds) when
    one was advertised.
    """

    def __init__(self, message: str, *, retry_after: float | None = None):
        super().__init__(message)
        self.retry_after = retry_after


def is_rate_limit_response(response) -> bool:
    """Whether a 403/429 response is throttling rather than a bot wall.

    Signals: a ``Retry-After`` header, an exhausted
    ``X-RateLimit-Remaining`` budget, or a body that says "rate
    limit".  A bare 403 carries none of these and stays classified
    as bot protection (RC-A A4-02).
    """
    if response is None or response.status_code not in (403, 429):
        return False
    headers = response.headers
    if headers.get("Retry-After"):
        return True
    remaining = headers.get("X-RateLimit-Remaining")
    if remaining is not None and str(remaining).strip() == "0":
        return True
    try:
        body = response.content[:8192].lower()
    except Exception:
        return False
    return b"rate limit" in body or b"rate_limit" in body


class SupportedVersionLookupError(RuntimeError):
    """The patch CLI failed to state a trustworthy version policy."""


class UnsupportedPackageError(SupportedVersionLookupError):
    """No patch in the bundle supports this package at all.

    Distinct from an unreadable lookup: the bundle answered, and
    the answer is that this leg has no compatible version.  It
    must never be classified as unrestricted ("Any"), or the leg
    is monitored and dispatched forever and fails every download
    (capcut/kazexor, 2026-12-28).
    """


def is_bot_challenge(response) -> bool:
    """Recognize Cloudflare challenge pages without relying on one status code."""
    if response is None:
        return False
    if str(response.headers.get("cf-mitigated", "")).casefold() == "challenge":
        return True
    content_type = str(response.headers.get("content-type", "")).casefold()
    if "html" not in content_type:
        return False
    body = response.content[:65536].lower()
    markers = (
        b"/cdn-cgi/challenge-platform/",
        b"cf_chl_",
        b"challenges.cloudflare.com",
        b"enable javascript and cookies to continue",
        b"just a moment",
    )
    return any(marker in body for marker in markers)


def clear_blocked_hosts() -> None:
    """Reset the per-process challenge circuit breaker (primarily for probes)."""
    _BLOCKED_HOSTS.clear()


def _positive_number_from_env(name: str, default: float) -> float:
    try:
        value = float(os.getenv(name, str(default)))
        return value if value > 0 else default
    except (TypeError, ValueError):
        return default


# --- Child-process environment isolation (P-07) ---------------------
# Third-party patch bundles are loaded by the CLI in jobs that also
# hold credentials (download / operations).  A bundle is executable
# code; the child process that loads it must never inherit the
# job's credentials through the environment.  run_process() strips
# credential-shaped variables by default; callers that genuinely
# need a credential in the child must say so explicitly.
# The runner's step-to-step injection files are stripped as well
# (reaudit2 H-2): GITHUB_ENV / GITHUB_PATH / GITHUB_OUTPUT /
# GITHUB_STEP_SUMMARY / GITHUB_STATE are paths the runner applies
# to later steps of the same job, so a bundle child that can write
# to them can plant a PATH shim or environment values for a later
# credential-bearing step even without seeing any credential
# itself.  The ACTIONS_* service URLs are runner control surface
# of the same kind (cache / results / runtime endpoints).
_RUNNER_CONTROL_ENV_EXACT = {
    "GITHUB_ENV",
    "GITHUB_PATH",
    "GITHUB_OUTPUT",
    "GITHUB_STEP_SUMMARY",
    "GITHUB_STATE",
    "ACTIONS_RUNTIME_URL",
    "ACTIONS_CACHE_URL",
    "ACTIONS_RESULTS_URL",
}
_CREDENTIAL_ENV_MARKERS = (
    "TOKEN",
    "SECRET",
    "PASSWORD",
    "PASSWD",
    "CREDENTIAL",
    "PRIVATE_KEY",
    "API_KEY",
    "APIKEY",
    "ACCESS_KEY",
    "AUTH",
    "PAT",
    "COOKIE",
    "SESSION",
)
_CREDENTIAL_ENV_EXACT = {
    "GH_TOKEN",
    "GITHUB_TOKEN",
    "ACTIONS_RUNTIME_TOKEN",
    "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
    "ACTIONS_ID_TOKEN_REQUEST_URL",
}


def _is_credential_env_name(name: str) -> bool:
    upper = name.upper()
    if upper in _CREDENTIAL_ENV_EXACT:
        return True
    # Match whole underscore-separated parts (plus the two joined
    # forms) so PATH, AUTHOR and similar innocent names survive.
    parts = set(upper.split("_"))
    if parts & set(_CREDENTIAL_ENV_MARKERS):
        return True
    return upper.endswith(("_API_KEY", "_PRIVATE_KEY", "_ACCESS_KEY"))


def _is_runner_control_env_name(name: str) -> bool:
    return name.upper() in _RUNNER_CONTROL_ENV_EXACT


def sanitized_child_env(env: dict | None = None) -> dict:
    """Environment for a child process with credentials removed.

    Runner step-injection variables (GITHUB_ENV and friends) are
    removed too; see _RUNNER_CONTROL_ENV_EXACT above.
    """
    source = os.environ if env is None else env
    return {
        name: value
        for name, value in source.items()
        if not _is_credential_env_name(name)
        and not _is_runner_control_env_name(name)
    }


def validate_public_https_url(url: str) -> str:
    """Refuse non-HTTPS or non-public download URLs (P-78).

    Provider responses decide where APK bytes come from; a
    downgraded http:// URL or a private/loopback/link-local target
    must never be fetched.  Hostnames are not resolved here (DNS
    rebinding is out of scope for this layer); IP literals and
    obviously-internal names are rejected outright.
    """
    parts = urlsplit(str(url or "").strip())
    if parts.scheme != "https":
        raise ValueError(f"refusing non-HTTPS download URL: {safe_url_for_log(url)}")
    hostname = (parts.hostname or "").casefold()
    if not hostname:
        raise ValueError(f"refusing download URL without a host: {safe_url_for_log(url)}")
    if hostname == "localhost" or hostname.endswith((".localhost", ".local", ".internal", ".intranet", ".home", ".corp")):
        raise ValueError(f"refusing internal download host: {hostname}")
    try:
        address = ipaddress.ip_address(hostname)
    except ValueError:
        address = None
    if address is not None and not address.is_global:
        raise ValueError(f"refusing non-public download address: {hostname}")
    return url

def safe_url_for_log(url: str) -> str:
    """Drop query strings/fragments so signed download credentials are never logged."""
    parts = urlsplit(url)
    hostname = (parts.hostname or "").casefold()
    path = parts.path
    if hostname == "dw.uptodown.com" and path.startswith("/dwn/"):
        path = "/dwn/<redacted>"
    elif hostname == "url-provider.aptoide.com" and path.startswith("/download/"):
        path = "/download/<redacted>"
    return f"{parts.scheme}://{parts.netloc}{path}"


def safe_text_for_log(value: object, limit: int = 500) -> str:
    """Redact every HTTP URL embedded in an exception or diagnostic message."""
    text = str(value).replace("\r", " ").replace("\n", " ").strip()
    text = re.sub(
        r"https?://[^\s)\]}>,;]+",
        lambda match: safe_url_for_log(match.group(0)),
        text,
    )
    return text[:limit]


def retry_after_seconds(response, attempt: int) -> float:
    """Honor Retry-After, otherwise return capped exponential backoff with jitter."""
    cap = _positive_number_from_env("HTTP_RETRY_MAX_SECONDS", 60)
    base = _positive_number_from_env("HTTP_RETRY_BASE_SECONDS", 5)
    header = response.headers.get("Retry-After") if response is not None else None

    if header:
        try:
            return min(cap, max(0.0, float(header)))
        except (TypeError, ValueError):
            try:
                retry_at = parsedate_to_datetime(header)
                if retry_at.tzinfo is None:
                    retry_at = retry_at.replace(tzinfo=timezone.utc)
                seconds = (retry_at - datetime.now(timezone.utc)).total_seconds()
                return min(cap, max(0.0, seconds))
            except (TypeError, ValueError, OverflowError, IndexError):
                pass

    exponential = base * (2 ** max(0, attempt - 1))
    jitter = random.uniform(0, min(base, 5))
    return min(cap, exponential + jitter)


def cf_aware_get(url: str, retries: int | None = None, **kwargs):
    """GET with retries and a fail-fast circuit breaker for bot challenges.

    Interactive Cloudflare challenges cannot be reliably completed by a
    headless GitHub Actions job. Retrying the same challenge for every version
    only wastes minutes and increases blocking. Once a host serves a confirmed
    challenge, further requests to that host fail immediately and the
    orchestrator can continue with another provider. Ordinary throttling and
    transport failures still use bounded exponential backoff.
    """
    from src import reset_http_session, session as current_session

    validate_public_https_url(url)
    _session = current_session

    if retries is None:
        retries = int(_positive_number_from_env("HTTP_RETRIES", 4))
    retries = max(1, retries)
    kwargs.setdefault("timeout", 30)
    safe_url = safe_url_for_log(url)
    hostname = (urlparse(url).hostname or "").casefold()
    if hostname in _BLOCKED_HOSTS:
        raise BotProtectionError(
            f"interactive bot protection already detected for {hostname}"
        )

    for attempt in range(1, retries + 1):
        response = None
        try:
            response = _session.get(url, **kwargs)
            # A redirect must not downgrade the scheme or land on a
            # non-public address (P-78).
            validate_public_https_url(str(getattr(response, "url", "") or url))
            if is_bot_challenge(response):
                challenge_hostname = (
                    urlparse(response.url).hostname or hostname
                ).casefold()
                if hostname:
                    _BLOCKED_HOSTS.add(hostname)
                if challenge_hostname:
                    _BLOCKED_HOSTS.add(challenge_hostname)
                status = response.status_code
                challenge_url = safe_url_for_log(response.url)
                response.close()
                raise BotProtectionError(
                    f"interactive bot protection returned HTTP {status} "
                    f"for {challenge_url}"
                )
            if is_rate_limit_response(response):
                # Throttling is transient and server-paced: surface it
                # as its own class, honoring Retry-After, and fail THIS
                # provider fast so the orchestrator moves to the next
                # one instead of burning the download budget retrying.
                wait = retry_after_seconds(response, 1)
                limited_hostname = (
                    urlparse(response.url).hostname or hostname
                ).casefold()
                status = response.status_code
                response.close()
                raise RateLimitError(
                    f"HTTP {status} rate limit from {limited_hostname}; "
                    f"server asks to retry after {wait:.0f}s",
                    retry_after=wait,
                )
            if response.status_code == 403:
                blocked_hostname = (
                    urlparse(response.url).hostname or hostname
                ).casefold()
                # RC-A A4-02: a plain 403 is NOT proof of an interactive
                # bot challenge (rate limits, geo, hotlink rules and plain
                # missing pages also 403, and apkmirror.py's own finding is
                # that blocking is path-dependent). Fail this request, but
                # do not poison the host process-wide — only a verified
                # challenge page (is_bot_challenge above) may do that.
                response.close()
                raise BotProtectionError(
                    f"HTTP 403 blocked automated requests to {blocked_hostname}"
                )

            if (
                response.status_code not in RETRYABLE_HTTP_STATUSES
                or attempt >= retries
            ):
                return response

            wait = retry_after_seconds(response, attempt)
            logging.warning(
                "HTTP %s from %s (attempt %d/%d); retrying in %.1fs",
                response.status_code,
                safe_url,
                attempt,
                retries,
                wait,
            )
            response.close()
        except BotProtectionError:
            raise
        except Exception as error:
            if attempt >= retries:
                raise
            _session = reset_http_session()
            wait = retry_after_seconds(None, attempt)
            logging.warning(
                "Request to %s failed on attempt %d/%d (%s); "
                "resetting session and retrying in %.1fs",
                safe_url,
                attempt,
                retries,
                error,
                wait,
            )

        time.sleep(wait)

    raise RuntimeError(f"GET retry loop ended unexpectedly for {safe_url}")


def _parseparam(s):
    while s[:1] == ";":
        s = s[1:]
        end = s.find(";")
        while end > 0 and (s.count('"', 0, end) - s.count('\\"', 0, end)) % 2:
            end = s.find(";", end + 1)
        if end < 0:
            end = len(s)
        f = s[:end]
        yield f.strip()
        s = s[end:]


def parse_header(line):
    """Parse a Content-type like header.
    Return the main content-type and a dictionary of options.
    """
    parts = _parseparam(";" + line)
    key = parts.__next__()
    pdict = {}
    for p in parts:
        i = p.find("=")
        if i >= 0:
            name = p[:i].strip().lower()
            value = p[i + 1 :].strip()
            if len(value) >= 2 and value[0] == value[-1] == '"':
                value = value[1:-1]
                value = value.replace("\\\\", "\\").replace('\\"', '"')
            pdict[name] = value
    return key, pdict

_FILE_VERSION_RE = re.compile(
    r"(\d+(?:\.\d+)+(?:[-_.](?:dev|rc|alpha|beta|preview|pre)(?:[._]?\d+)?)?)",
    re.IGNORECASE,
)


def _file_version_key(file: Path) -> tuple:
    """Version order of a tool filename, for newest-file selection."""
    from src.versioning import version_name_order_key

    match = _FILE_VERSION_RE.search(file.name)
    if not match:
        return ((0,), 0, 0)
    return version_name_order_key(match.group(1)) or ((0,), 0, 0)


def find_file(files: list[Path], prefix: str = None, suffix: str = None, contains: str = None, exclude: list = None) -> Path | None:
    """Find a file with various matching criteria.

    When several files match, the newest versioned one wins:
    superseded tool files accumulate in the restored tools cache,
    and returning the first match let an ancient jar shadow the
    current one (2026-12-25).  Unversioned matches keep their
    original order.
    """
    if exclude is None:
        exclude = []

    def matches(file: Path, apply_exclude: bool) -> bool:
        if apply_exclude and any(
            excl.lower() in file.name.lower() for excl in exclude
        ):
            return False
        if prefix and not file.name.startswith(prefix):
            return False
        if suffix and not file.name.endswith(suffix):
            return False
        if contains and contains.lower() not in file.name.lower():
            return False
        return True

    for apply_exclude in (True, False):
        if not apply_exclude and not exclude:
            break
        candidates = [
            file for file in files if matches(file, apply_exclude)
        ]
        if candidates:
            return max(
                enumerate(candidates),
                key=lambda item: (_file_version_key(item[1]), -item[0]),
            )[1]
    return None


def find_morphe_cli(files: list[Path]) -> Path | None:
    """The newest Morphe CLI jar among downloaded/cached tool files.

    The CLI asset was renamed from ``morphe-cli-*.jar`` to
    ``morphe-desktop-*.jar``; preferring the old name whenever one
    survived in the tools cache ran an ancient CLI over the current
    desktop jar (2026-12-25).  Both names compete on version order
    alone, with dev builds used only when no stable jar exists.
    """
    candidates = [
        file
        for file in files
        if file.suffix == ".jar"
        and "morphe" in file.name.lower()
        and "sources" not in file.name.lower()
        and "javadoc" not in file.name.lower()
    ]
    stable = [file for file in candidates if "dev" not in file.name.lower()]
    pool = stable or candidates
    if not pool:
        return None
    return max(
        enumerate(pool),
        key=lambda item: (_file_version_key(item[1]), -item[0]),
    )[1]


def find_latest_patch_bundle(
    files: list[Path], suffixes: tuple[str, ...]
) -> Path | None:
    """Select the newest versioned patch bundle from a release's assets."""
    candidates = [
        file for file in files
        if file.suffix in suffixes and "patches" in file.name.lower()
    ]
    if not candidates:
        candidates = [file for file in files if file.suffix in suffixes]
    if not candidates:
        return None
    # Shared prerelease semantics: ``-dev.10`` > ``-dev.2`` and a
    # same-core stable bundle beats its dev builds.  The old
    # core-only key left those ties to filename order.
    return max(
        candidates, key=lambda file: (_file_version_key(file), file.name)
    )


def find_apksigner() -> str | None:
    """Locate apksigner in the pinned build-tools version only (RC7-02).

    No PATH lookup and no highest-version scan: the tool that signs
    and verifies releases must be the exact pinned build-tools
    version (``src.apk_identity.PINNED_BUILD_TOOLS_VERSION``), so a
    runner-image update can never silently swap it.  Returns ``None``
    when the pinned directory holds no apksigner.
    """
    from src import apk_identity

    executable_names = ("apksigner.bat", "apksigner.exe", "apksigner")
    for version_dir in apk_identity.pinned_build_tools_dirs():
        for name in executable_names:
            apksigner_path = version_dir / name
            if apksigner_path.is_file():
                return str(apksigner_path)

    logging.error(
        "No apksigner found in pinned Android SDK build-tools %s",
        apk_identity.PINNED_BUILD_TOOLS_VERSION,
    )
    return None


def find_zipalign() -> str | None:
    """Locate zipalign in the pinned build-tools version only (RC7-02).

    Same rule as :func:`find_apksigner`: the pinned version only, no
    PATH lookup, no highest-version scan.
    """
    from src import apk_identity

    executable_names = ("zipalign.exe", "zipalign")
    for version_dir in apk_identity.pinned_build_tools_dirs():
        for name in executable_names:
            zipalign_path = version_dir / name
            if zipalign_path.is_file():
                return str(zipalign_path)

    logging.error(
        "No zipalign found in pinned Android SDK build-tools %s",
        apk_identity.PINNED_BUILD_TOOLS_VERSION,
    )
    return None

def _default_process_timeout() -> float:
    """Default wall-clock bound for one CLI launch (``CLI_PROCESS_TIMEOUT``).

    900 s is deliberately generous -- legitimate patch runs on large
    APKs take minutes, not quarters of an hour -- while still ensuring
    a *hung* tool is killed and classified long before it can consume
    a whole 60-minute job (C2-09 / C10-08).  ``0`` disables the bound.
    """
    try:
        value = float(os.getenv("CLI_PROCESS_TIMEOUT", "").strip() or 900.0)
    except ValueError:
        return 900.0
    return value if value >= 0 else 900.0


def list_versions_timeout() -> float:
    """Dedicated cap for CLI version-list calls (``CLI_LIST_VERSIONS_TIMEOUT``).

    Version listing is a metadata query, not a patch run: it must not
    inherit the 900 s patch-execution default.  Default 120 s; ``0``
    disables the dedicated cap (the download-budget cap in
    :func:`run_process` still applies).
    """
    try:
        value = float(os.getenv("CLI_LIST_VERSIONS_TIMEOUT", "").strip() or 120.0)
    except ValueError:
        return 120.0
    return value if value >= 0 else 120.0


def _log_cli_output(line: str) -> None:
    """Stream a CLI child's output line into the log (visible, not silent)."""
    logging.info(
        "cli: %s",
        console_output.neutralize_workflow_commands(line.rstrip()),
    )


def run_process(
    command: List[str],
    cwd: Optional[Path] = None,
    capture: bool = False,
    stream: bool = False,
    silent: bool = False,
    check: bool = True,
    shell: bool = False,
    on_output: Optional[Callable[[str], None]] = None,
    timeout: Optional[float] = None,
    env: Optional[dict] = None,
    inherit_credentials: bool = False,
) -> Optional[str]:
    if timeout is None:
        timeout = _default_process_timeout()
    # HQ-C-11: cap every build subprocess at the remaining build
    # budget; raises BuildBudgetExhausted when it is spent.
    # Budget-stall fix: apply the download budget cap as well, so a
    # subprocess launched inside a download run (the CLI version-list
    # call above all) can never outlive the budget governing the run.
    from src import run_budget as _run_budget
    timeout = _run_budget.cap_build_timeout(timeout)
    timeout = _run_budget.cap_download_timeout(timeout)
    if not shell:
        # Single seam for every CLI launch: bundles that embed slf4j classes
        # missing from the CLI need a supplemental class-path entry (cli_launch).
        command = cli_launch.prepare_command(command)
    # P-07: children (above all the CLI loading third-party patch
    # bundles) never inherit job credentials unless the caller
    # explicitly opts in.  Opting in to credentials does not opt
    # in to the runner step-injection files: those stay stripped
    # on both paths (reaudit2 H-2).
    if inherit_credentials:
        child_env = {
            name: value
            for name, value in (
                os.environ if env is None else env
            ).items()
            if not _is_runner_control_env_name(name)
        }
    else:
        child_env = sanitized_child_env(env)
    process = subprocess.Popen(
        command,
        cwd=str(cwd) if cwd else None,
        env=child_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
        shell=shell,
        # Audit A-budget M-2: run the child in its own session so the
        # watchdog can kill the whole process GROUP. Killing only the
        # direct child left grandchildren running -- and a grandchild
        # inheriting the stdout pipe kept the reader blocked on
        # readline forever, defeating the timeout entirely.
        start_new_session=True,
    )

    output_lines = []
    timed_out = False
    watchdog: Optional[threading.Timer] = None
    if timeout and timeout > 0:
        # The read loop below blocks on readline, so the deadline is
        # enforced by a watchdog that kills the child; the loop then
        # sees EOF and the timed_out flag converts the outcome into a
        # classifiable TimeoutExpired instead of a bare kill code.
        def _expire() -> None:
            nonlocal timed_out
            delivered = False
            try:
                if hasattr(os, "killpg"):
                    os.killpg(process.pid, signal.SIGKILL)
                else:  # pragma: no cover - non-POSIX fallback
                    process.kill()
                delivered = True
            except OSError:
                # The process may already have exited in the race
                # window; only a delivered kill marks the run timed out.
                delivered = process.poll() is None
                if delivered:
                    try:
                        process.kill()
                    except OSError:
                        pass
            if delivered:
                timed_out = True
            # Unblock the reader even if a stray grandchild survived
            # and still holds the pipe: closing our end forces EOF.
            try:
                if process.stdout is not None:
                    process.stdout.close()
            except (OSError, ValueError):
                pass

        watchdog = threading.Timer(timeout, _expire)
        watchdog.daemon = True
        watchdog.start()

    try:
        for line in iter(process.stdout.readline, ''):
            if line:
                if on_output:
                    on_output(line)
                if not silent:
                    console_output.safe_print_external(line.rstrip(), flush=True)
                if capture:
                    output_lines.append(line)
        process.stdout.close()
        return_code = process.wait()

        if timed_out:
            raise subprocess.TimeoutExpired(command, timeout)

        if check and return_code != 0:
            raise subprocess.CalledProcessError(return_code, command)

        return ''.join(output_lines).strip() if capture else None

    except FileNotFoundError:
        console_output.safe_print(f"Command not found: {command[0]}", flush=True)
        exit(1)
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
        # A failed child process is a diagnosis, not a generic crash: the
        # caller needs the exit code and the command to classify the
        # failure. Converting it to a bare exit(1) here destroyed both
        # (every CLI failure surfaced upstream as "SystemExit: 1").
        raise
    except Exception as e:
        console_output.safe_print(f"Error while running command: {e}", flush=True)
        exit(1)
    finally:
        if watchdog is not None:
            watchdog.cancel()

_PRERELEASE_RANKS = (
    ("alpha", 0),
    ("snapshot", 0),
    ("dev", 0),
    ("beta", 1),
    ("preview", 2),
    ("rc", 2),
    ("pre", 2),
)


def _stability_component(version: str) -> list[int]:
    """Rank prerelease suffixes below the same version without one.

    RC-A A4-01: ``1.2.3-rc1`` used to compare EQUAL to ``1.2.3`` here, so
    "latest" selection could silently pick a prerelease (or the stable
    build, depending on page order). A separator-delimited prerelease
    token ranks below the plain release.
    """
    lowered = version.casefold()
    for token, rank in _PRERELEASE_RANKS:
        match = re.search(rf"[-+_.]{token}[._]?(\d*)(?![a-z])", lowered)
        if match:
            return [0, rank, int(match.group(1)) if match.group(1) else 0]
    return [1, 9, 0]


def normalize_version(version: str) -> list[int]:
    # PDCA P-73: ``+...`` build metadata and a trailing calendar date
    # are provenance, not version components.  Without this,
    # ``26.22.0+rc3-2026.12.02`` outranked the plain ``26.22.0``
    # release and ``26.16.0-rc2-2026.09.08`` outranked ``26.16.0``.
    original = version
    version = version.split('+', 1)[0]
    version = re.sub(r"[-_.]\d{4}\.\d{1,2}\.\d{1,2}$", "", version)
    # D-04: the prerelease number is not a version component
    # (1.2.3-dev.1 must not outrank 1.2.3 via a 4th component).
    version = re.sub(
        r"[-+_.](?:alpha|beta|preview|pre|rc|dev|snapshot)"
        r"(?:[._]?\d+)?(?![a-z])",
        "", version, flags=re.IGNORECASE)
    parts = version.split('.')
    normalized = []
    for part in parts:
        match = re.match(r'(\d+)', part)
        if match:
            normalized.append(int(match.group(1)))
        else:
            normalized.append(0)
    
    # RC-A A4-01: pad to a fixed width so 1.2 and 1.2.0 compare equal
    # (as src/versioning.py treats them) instead of the shorter list
    # comparing lower.
    while len(normalized) < 6:
        normalized.append(0)

    # Include build number in comparison for versions like "6.6 build 002"
    build_match = re.search(r'build[-\s]+(\d+)', version, re.IGNORECASE)
    normalized.append(int(build_match.group(1)) if build_match else 0)

    # Also check for parentheses format like "32.30.0(1575420)"
    paren_match = re.search(r'\((\d+)\)$', version)
    normalized.append(int(paren_match.group(1)) if paren_match else 0)

    # D-04: a prerelease token after '+' (26.22.0+rc3) ranks below
    # the plain release, matching src/versioning.py.
    normalized.extend(_stability_component(original))
    return normalized

def get_highest_version(versions: list[str]) -> str | None:
    if not versions:
        return None
    # PDCA P-73: deterministic on ties -- the plain spelling wins
    # over an equivalent decorated one ("26.22.0" over
    # "26.22.0+rc3-2026.12.02"), regardless of input order.
    return max(
        versions,
        key=lambda v: (normalize_version(v), -len(v), v),
    )

_LOG_LEVEL_PREFIXES = ("info:", "warning:", "warn:", "debug:", "trace:")
_NO_COMPATIBLE_VERSIONS = "no compatible versions found"

# Header/descriptor lines that Morphe CLI emits as part of list-versions output
# but are NOT version policy tokens.  They must be stripped before comparing
# policy_lines against {"any", "null"}.
_POLICY_NOISE_PREFIXES = (
    "most common compatible versions",   # "Most common compatible versions:"
    "- \"",                              # ' - "Remove all receivers" ...'
    "- '",
    "universal patches must",            # WARNING continuation lines
    "declared at ",                      # stack-like lines from PatchLoader
    "app.template.",                     # fully-qualified class names
    "app.morphe.",
    "nov ",                              # JVM timestamp lines "Nov 22, 2026 ..."
    "jan ", "feb ", "mar ", "apr ",
    "may ", "jun ", "jul ", "aug ",
    "sep ", "oct ", "nov ", "dec ",
)


def _package_has_patches(
    package_name: str, cli: str, patches: str, *, is_morphe_cli: bool
) -> Optional[bool]:
    """Return whether the bundle has at least one patch for ``package_name``.

    ``None`` means the question cannot be answered (non-Morphe CLI syntax or the
    command failed), which callers must treat as "not proven".
    """
    if not is_morphe_cli:
        return None
    output = run_process(
        ['java', '-jar', cli, 'list-patches', '--patches', patches, '-f', package_name],
        capture=True,
        silent=True,
        check=False,
        timeout=list_versions_timeout(),
        on_output=_log_cli_output,
    )
    if not output:
        return None
    return any(line.strip().startswith("Name:") for line in output.splitlines())


def get_supported_version_candidates(
    package_name: str, cli: str, patches: str
) -> list[VersionCandidate]:
    # Morphe CLI and ReVanced CLI have different list-versions syntax.
    # CLI-kind detection lives in src/cli_compat.py (single source of truth);
    # imported locally to avoid a circular import (cli_compat itself uses
    # this module's run_process()).
    if str(patches).endswith(".reseam"):
        # Reseam: compatible versions come from the signed release
        # index (patches.json beside the bundle), validated
        # fail-closed against the pinned bundle signer.  No CLI
        # list-versions call exists for this engine.
        import json as _json

        from src import reseam_index

        index_path = Path(patches).parent / "patches.json"
        try:
            index = reseam_index.parse_index(
                _json.loads(index_path.read_text(encoding="utf-8")),
                expected_public_key=reseam_index.ANDDEA_BUNDLE_PUBLIC_KEY,
            )
        except Exception as error:
            raise SupportedVersionLookupError(
                f"Reseam patches.json beside {patches} is missing or "
                f"rejected: {error}"
            ) from error
        release = reseam_index.latest_stable_release(index)
        versions = reseam_index.compatible_versions(release, package_name)
        if not versions:
            raise UnsupportedPackageError(
                f"Reseam bundle declares no compatible version for "
                f"{package_name}"
            )
        candidates = [VersionCandidate(name=v) for v in versions]
        candidates.sort(key=candidate_order_key, reverse=True)
        logging.info(
            "Reseam compatible versions for %s: %s",
            package_name,
            [candidate.describe() for candidate in candidates],
        )
        return candidates
    from src import cli_compat
    kind = cli_compat.detect_cli_kind(Path(cli))
    is_morphe_cli = kind == cli_compat.MORPHE
    is_revanced_v5_or_newer = kind == cli_compat.REVANCED_V5PLUS

    if is_morphe_cli:
        # morphe-cli は --patches フラグを使う（-p は存在しない）
        morphe_patches_flag = '--patches'
        cmd = [
            'java', '-jar', cli,
            'list-versions',
            morphe_patches_flag, patches,
            '-f', package_name,
        ]
    elif is_revanced_v5_or_newer:
        # ReVanced CLI v5+: list-versions <bundle> [-f <package>]
        cmd = [
            'java', '-jar', cli,
            'list-versions',
            patches,
            '-f', package_name,
        ]
    else:
        # ReVanced CLI v4: list-versions [-f <package>] <bundle>
        cmd = [
            'java', '-jar', cli,
            'list-versions',
            '-f', package_name,
            patches,
        ]

    # Budget-stall fix: dedicated 120 s cap (not the 900 s patch-run
    # default), output streamed to the log instead of silent, and the
    # time spent is entered into the budget consumption ledger.
    from src import run_budget as _run_budget

    _started = time.monotonic()
    try:
        output = run_process(
            cmd,
            capture=True,
            silent=True,
            check=False,
            timeout=list_versions_timeout(),
            on_output=_log_cli_output,
        )
    finally:
        _run_budget.record_consumption("cli_list_versions")
    logging.info(
        "list-versions for %s took %.1fs", package_name, time.monotonic() - _started
    )

    if not output:
        raise SupportedVersionLookupError(
            "list-versions returned no output; refusing to assume the latest release"
        )

    lines = output.splitlines()
    logging.info(f"CLI raw output lines: {lines}")

    # Detect CLI error/usage output (wrong syntax, unrecognized args, etc.)
    # Check all lines because Morphe CLI prefixes output with "INFO: Running in Headless environment..."
    all_output_lower = output.lower()
    if 'missing required option' in all_output_lower or 'unmatched argument' in all_output_lower:
        raise SupportedVersionLookupError(
            "list-versions returned error/usage output (missing option or unmatched argument)"
        )
    if any(
        line.strip().casefold().startswith(("usage:", "error:", "exception:"))
        for line in lines
    ):
        raise SupportedVersionLookupError("list-versions returned error/usage output")

    candidates = parse_candidates(output)
    if not candidates:
        meaningful = [line.strip() for line in lines if line.strip()]
        # CLIs prefix diagnostics with a log level (INFO:, WARN:, WARNING:, ...).
        # Those lines are never version policy, whatever the level spelling is.
        # Additionally, Morphe CLI emits human-readable header / descriptor lines
        # (e.g. "Most common compatible versions:", patch listing lines like
        # ' - "Remove all receivers" ...', JVM timestamp lines, etc.) that are
        # also not version policy tokens and must be filtered out before we can
        # reliably compare against {"any", "null"}.
        def _is_policy_noise(line: str) -> bool:
            lc = line.casefold()
            if lc.startswith(_LOG_LEVEL_PREFIXES):
                return True
            if lc.startswith(_POLICY_NOISE_PREFIXES):
                return True
            # Bundle descriptor from the PatchLoader universal-patch
            # warning, any bundle: "<Name> Patches <ver> (<path>.mpp)".
            if re.match(r"^.+ patches [0-9][^ ]* \(.*\.(?:mpp|rvp)\)$", lc):
                return True
            # Lines that end with a colon are section headers, not policy tokens.
            if lc.endswith(":"):
                return True
            return False

        policy_lines = {
            line.casefold()
            for line in meaningful
            if not _is_policy_noise(line)
        }
        if policy_lines <= {"any", "null"}:
            if any(_NO_COMPATIBLE_VERSIONS in line.casefold() for line in meaningful):
                # "No compatible versions found" means either "the patches accept
                # every version" (universal patches such as Hide ADB status) or
                # "no patch targets this package".  Only the former may fall
                # through to the latest release, so ask the CLI which patches
                # apply to the package.
                has_patches = _package_has_patches(
                    package_name, cli, patches, is_morphe_cli=is_morphe_cli
                )
                if has_patches is False:
                    raise UnsupportedPackageError(
                        f"no patch in the bundle supports {package_name}; "
                        "list-versions reported no compatible versions"
                    )
                if has_patches is not True:
                    # Unproven (CLI failure / non-Morphe bundle):
                    # a transient failure must not become a
                    # permanent unsupported classification.
                    raise SupportedVersionLookupError(
                        f"could not prove whether any patch supports "
                        f"{package_name}; list-versions reported no "
                        "compatible versions"
                    )
            elif not policy_lines:
                # HQ #9: heading/log-only output carries NO policy at
                # all. The empty set is a subset of {"any", "null"},
                # but absence of a policy is not an unrestricted
                # policy: only an explicit any/null token (or the
                # proven universal-patch case above) may select the
                # latest release. Anything else stops the leg instead
                # of silently unpinning a version-pinned app.
                raise SupportedVersionLookupError(
                    "list-versions output contained no version policy "
                    "(heading/log lines only); refusing to assume the "
                    "latest release"
                )
            logging.info(
                "Patch compatibility is unrestricted (%s); using the latest release",
                ", ".join(sorted(policy_lines)) or "no version constraint",
            )
            return []
        raise SupportedVersionLookupError(
            "list-versions output contained no recognized version, any, or null policy"
        )

    # PDCA P-73: name order first, versionCode breaks same-name ties,
    # so the selected candidate never depends on CLI output order.
    candidates.sort(key=candidate_order_key, reverse=True)
    logging.info(
        "CLI parsed compatible versions: %s",
        [candidate.describe() for candidate in candidates],
    )
    return candidates


def get_supported_versions(package_name: str, cli: str, patches: str) -> list[str]:
    """Backward-compatible list of version names for older callers."""
    return [
        candidate.name
        for candidate in get_supported_version_candidates(package_name, cli, patches)
    ]


def get_supported_version(package_name: str, cli: str, patches: str) -> Optional[str]:
    """Backward-compatible helper returning only the newest compatible version."""
    versions = get_supported_versions(package_name, cli, patches)
    return versions[0] if versions else None

def extract_filename(response, fallback_url=None) -> str:
    cd = response.headers.get('content-disposition')
    if cd:
        _, params = parse_header(cd)
        filename = params.get('filename') or params.get('filename*')
        if filename:
            # The name comes from the server; never let it carry directory
            # components into a local write path.
            name = Path(unquote(filename)).name
            if name:
                return name

    parsed = urlparse(response.url)
    query_params = parse_qs(parsed.query)
    rcd = query_params.get('response-content-disposition')
    if rcd:
        _, params = parse_header(unquote(rcd[0]))
        filename = params.get('filename') or params.get('filename*')
        if filename:
            name = Path(unquote(filename)).name
            if name:
                return name

    path = urlparse(fallback_url or response.url).path
    return unquote(Path(path).name)

def detect_github_release(
    user: str,
    repo: str,
    tag: str,
    retries: int = 3,
    retry_delay: int = 10,
    *,
    include_prereleases: bool = True,
) -> dict:
    import time

    last_err = None
    for attempt in range(1, retries + 1):
        try:
            return _detect_github_release_once(
                user,
                repo,
                tag,
                include_prereleases=include_prereleases,
            )
        except Exception as e:
            last_err = e
            if _is_rate_limit_error(e):
                # Rate limiting is server-paced and usually far longer
                # than the fixed retry delay: retrying on a 10 s clock
                # only burns the download budget.  Fail fast so the
                # caller can move to the next provider.
                logging.warning(
                    f"⚠️  GitHub release fetch for {user}/{repo} was rate "
                    f"limited ({e}); not retrying on the fixed delay"
                )
                raise
            if attempt < retries:
                logging.warning(
                    f"⚠️  GitHub release fetch failed for {user}/{repo} "
                    f"(attempt {attempt}/{retries}): {e} — retrying in {retry_delay}s..."
                )
                time.sleep(retry_delay)
            else:
                logging.error(
                    f"❌ GitHub release fetch failed for {user}/{repo} "
                    f"after {retries} attempts: {e}"
                )
    raise last_err


def _is_rate_limit_error(error: BaseException) -> bool:
    """Whether an exception is a GitHub/API rate-limit rejection."""
    if isinstance(error, RateLimitError):
        return True
    if "ratelimit" in type(error).__name__.casefold().replace("_", ""):
        return True  # PyGithub's RateLimitExceededException, duck-typed
    status = getattr(error, "status", None)
    if status in (403, 429):
        return "rate limit" in str(error).casefold()
    return False


def _detect_github_release_once(
    user: str,
    repo: str,
    tag: str,
    *,
    include_prereleases: bool = True,
) -> dict:
    # Honour a ``utils.gh`` assigned by tests/callers; otherwise
    # resolve the lazy PyGithub client from the package.
    gh = globals().get("gh")
    if gh is None:
        from src import gh

    repo_obj = gh.get_repo(f"{user}/{repo}")

    if tag in ["latest", "latest-tag"]:
        releases = list(repo_obj.get_releases())
        if not include_prereleases:
            releases = [
                release
                for release in releases
                if not release.prerelease and not release.draft
            ]
        if not releases:
            raise ValueError(f"No releases found for {user}/{repo}")
        release = max(releases, key=lambda x: x.created_at)
        logging.info(f"Fetched latest release: {release.tag_name}")
        return release.raw_data

    if tag in ["", "dev", "prerelease"]:
        releases = list(repo_obj.get_releases())
        if not releases:
            raise ValueError(f"No releases found for {user}/{repo}")

        if tag == "":
            release = max(releases, key=lambda x: x.created_at)
        elif tag == "dev":
            devs = [r for r in releases if 'dev' in r.tag_name.lower()]
            if not devs:
                raise ValueError(f"No dev release found for {user}/{repo}")
            release = max(devs, key=lambda x: x.created_at)
        else:
            pres = [r for r in releases if r.prerelease]
            if not pres:
                raise ValueError(f"No prerelease found for {user}/{repo}")
            release = max(pres, key=lambda x: x.created_at)

        logging.info(f"Fetched release: {release.tag_name}")
        return release.raw_data

    try:
        release = repo_obj.get_release(tag)
        logging.info(f"Fetched release: {release.tag_name}")
        return release.raw_data
    except Exception as e:
        logging.error(f"Error fetching release {tag} for {user}/{repo}: {e}")
        raise


def detect_gitlab_release(
    user: str,
    repo: str,
    tag: str = "latest",
    retries: int = 3,
    retry_delay: int = 10,
) -> dict:
    import json
    import urllib.parse
    import urllib.request

    project_slug = urllib.parse.quote(f"{user}/{repo}", safe="")
    url = f"https://gitlab.com/api/v4/projects/{project_slug}/releases"

    req = urllib.request.Request(
        url,
        headers={"User-Agent": "Morphe-AutoBuilds", "Accept": "application/json"},
    )
    last_err = None
    for attempt in range(1, retries + 1):
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                if not data:
                    raise ValueError(f"No releases found for GitLab repo {user}/{repo}")

                selected = None
                if tag in ["latest", "latest-tag", ""]:
                    selected = data[0]
                else:
                    for rel in data:
                        if rel.get("tag_name") == tag or rel.get("name") == tag:
                            selected = rel
                            break
                    if not selected:
                        # RC-C C-A13: a typo'd/renamed tag used to fall back
                        # silently to the newest release, building against
                        # a bundle/CLI nobody pinned. Fail loudly instead.
                        raise ValueError(
                            f"GitLab repo {user}/{repo} has no release for tag {tag!r}"
                        )

                assets = []
                for link in selected.get("assets", {}).get("links", []):
                    download_url = link.get("direct_asset_url") or link.get("url")
                    assets.append(
                        {
                            "name": link.get("name"),
                            "browser_download_url": download_url,
                        }
                    )
                for src in selected.get("assets", {}).get("sources", []):
                    assets.append(
                        {
                            "name": f"{repo}-{selected.get('tag_name')}.{src.get('format')}",
                            "browser_download_url": src.get("url"),
                        }
                    )

                logging.info(f"Fetched GitLab release: {selected.get('tag_name')}")
                return {
                    "tag_name": selected.get("tag_name"),
                    "name": selected.get("name"),
                    "assets": assets,
                    "created_at": selected.get("created_at"),
                }
        except Exception as e:
            last_err = e
            if attempt < retries:
                logging.warning(
                    f"⚠️  GitLab release fetch failed for {user}/{repo} "
                    f"(attempt {attempt}/{retries}): {e} — retrying in {retry_delay}s..."
                )
                time.sleep(retry_delay)
            else:
                logging.error(
                    f"❌ GitLab release fetch failed for {user}/{repo} "
                    f"after {retries} attempts: {e}"
                )
    raise last_err


def detect_codeberg_release(
    user: str,
    repo: str,
    tag: str = "latest",
    retries: int = 3,
    retry_delay: int = 10,
) -> dict:
    """Fetch a Codeberg (Gitea/Forgejo) release in the GitHub shape.

    Selection mirrors detect_gitlab_release: "latest" takes the
    newest published release (the API lists newest first, prerelease
    dev builds included, drafts excluded); an exact tag must exist
    or the lookup fails loudly instead of falling back.
    """
    import json
    import urllib.request

    url = (
        f"https://codeberg.org/api/v1/repos/{user}/{repo}"
        "/releases?limit=100"
    )
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "Morphe-AutoBuilds", "Accept": "application/json"},
    )
    last_err = None
    for attempt in range(1, retries + 1):
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                published = [
                    rel
                    for rel in data
                    if isinstance(rel, dict)
                    and rel.get("published_at")
                    and not rel.get("draft")
                ]
                if not published:
                    raise ValueError(
                        f"No releases found for Codeberg repo {user}/{repo}"
                    )

                selected = None
                if tag in ["latest", "latest-tag", ""]:
                    selected = published[0]
                else:
                    for rel in published:
                        if rel.get("tag_name") == tag or rel.get("name") == tag:
                            selected = rel
                            break
                    if not selected:
                        raise ValueError(
                            f"Codeberg repo {user}/{repo} has no release "
                            f"for tag {tag!r}"
                        )

                assets = [
                    {
                        "name": asset.get("name"),
                        "browser_download_url": asset.get(
                            "browser_download_url"
                        ),
                    }
                    for asset in selected.get("assets", [])
                    if isinstance(asset, dict)
                ]
                logging.info(
                    f"Fetched Codeberg release: {selected.get('tag_name')}"
                )
                return {
                    "tag_name": selected.get("tag_name"),
                    "name": selected.get("name"),
                    "assets": assets,
                    "created_at": selected.get("published_at"),
                }
        except Exception as e:
            last_err = e
            if attempt < retries:
                logging.warning(
                    f"⚠️  Codeberg release fetch failed for {user}/{repo} "
                    f"(attempt {attempt}/{retries}): {e} — retrying in {retry_delay}s..."
                )
                time.sleep(retry_delay)
            else:
                logging.error(
                    f"❌ Codeberg release fetch failed for {user}/{repo} "
                    f"after {retries} attempts: {e}"
                )
    raise last_err
