"""Last-resort browser discovery for public APK mirror pages.

The browser is only used to render normal public pages and discover a concrete
release URL. CAPTCHA solving is intentionally unsupported, and every downloaded
archive is still validated against the requested Android manifest identity by
the caller.
"""

from __future__ import annotations

import functools
import hashlib
import logging
import os
import re
import shutil
import subprocess
import threading
import time
import zipfile
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urljoin, urlparse

from src import providers, utils
from src.versioning import VersionCandidate


@dataclass(frozen=True)
class BrowserDownload:
    url: str
    headers: dict[str, str]
    source: str


class BrowserFallbackError(RuntimeError):
    pass


_CHALLENGE_MARKERS = (
    "just a moment",
    "verify you are human",
    "checking your browser",
    "cf-chl-",
    "challenges.cloudflare.com",
    "recaptcha",
    "hcaptcha",
)
_UPTODOWN_LOCALES = ("en", "id", "jp", "cn")

# Hard ceiling on rendered Uptodown history pages per lookup. Rationale:
# the configured slug deserves one render per locale (4), and at most two
# generated fallback slugs deserve the same treatment, so the budget is
# 3 slugs x 4 locales = 12 renders. The previous unbounded sweep rendered
# 27 slugs x 4 locales = 108 history pages for youtube and burned about
# six minutes before failing anyway; a version that has not matched by
# the third slug is not going to match on the twenty-seventh.
_MAX_UPTODOWN_RENDER_ATTEMPTS = 12


def _driver_paths() -> tuple[str | None, str | None]:
    """Use runner-provided binaries; never download a driver at runtime."""
    chrome = (
        shutil.which("google-chrome")
        or shutil.which("google-chrome-stable")
        or shutil.which("chromium")
        or shutil.which("chromium-browser")
    )
    driver = shutil.which("chromedriver")
    driver_root = os.getenv("CHROMEWEBDRIVER", "").strip()
    if not driver and driver_root:
        candidate = Path(driver_root)
        if candidate.is_dir():
            candidate = candidate / "chromedriver"
        if candidate.is_file():
            driver = str(candidate)
    return chrome, driver


def _challenge_present(title: str, html: str) -> bool:
    sample = f"{title}\n{html[:131072]}".casefold()
    return any(marker in sample for marker in _CHALLENGE_MARKERS)


def _is_challenge_failure(error: BaseException) -> bool:
    """True when a lookup failure was caused by a bot challenge.

    ``_wait_for_normal_page`` raises with "browser challenge" in the
    message; also accept the raw page markers in case a driver error
    surfaces the challenge page text directly.
    """
    text = f"{type(error).__name__}: {error}".casefold()
    return "browser challenge" in text or any(
        marker in text for marker in _CHALLENGE_MARKERS
    )


def _is_uptodown_host(host: str) -> bool:
    value = host.casefold().rstrip(".")
    return value == "uptodown.com" or value.endswith(".uptodown.com")


def _is_apkmirror_host(host: str) -> bool:
    value = host.casefold().rstrip(".")
    return value == "apkmirror.com" or value.endswith(".apkmirror.com")


def _safe_download_url(raw: str, page_url: str) -> str | None:
    value = (raw or "").strip()
    if not value:
        return None
    if value.startswith("//"):
        return "https:" + value
    if value.startswith(("http://", "https://")):
        return value
    if value.startswith("/dwn/"):
        return "https://dw.uptodown.com" + value
    if "/" not in value and len(value) > 20:
        return f"https://dw.uptodown.com/dwn/{value}"
    return urljoin(page_url, value)


def _is_direct_uptodown_file_url(url: str) -> bool:
    """Allow only Uptodown's concrete binary CDN URL, never arbitrary hosts."""
    parsed = urlparse(url)
    return (
        parsed.scheme == "https"
        and (parsed.hostname or "").casefold() == "dw.uptodown.com"
        and parsed.path.startswith("/dwn/")
        and len(parsed.path) > len("/dwn/")
    )


def _is_generic_uptodown_url(url: str) -> bool:
    """Return True for app-level URLs that do not identify one release.

    ``/android/download`` is the current release page and must never be treated
    as proof for a historical version. A historical release URL has an
    identifier after ``download``; direct ``dw.uptodown.com/dwn`` links are
    concrete release URLs.
    """
    parsed = urlparse(url)
    host = (parsed.hostname or "").casefold()
    path = parsed.path.rstrip("/")
    if host == "dw.uptodown.com" and path.startswith("/dwn/"):
        return False
    parts = [part for part in path.casefold().split("/") if part]
    if "download" not in parts:
        return True
    index = max(i for i, part in enumerate(parts) if part == "download")
    return index == len(parts) - 1


def _version_target_page_url(target: dict, history_url: str) -> str | None:
    """Resolve one exact Uptodown version-card URL without falling to latest.

    Current Uptodown history cards can carry ``data-version-id``, ``data-url``
    and ``data-extra-url`` instead of a concrete href. For an exact historical
    card, construct ``.../android/download/<version-id>`` only when the card's
    root is itself an Uptodown URL. Generic ``/android/download`` is never
    returned.
    """
    history = urlparse(history_url)
    if history.scheme != "https" or not _is_uptodown_host(history.hostname or ""):
        return None

    data_url = str(target.get("dataUrl") or target.get("raw") or "").strip()
    href = str(target.get("href") or "").strip()
    version_id = str(target.get("dataVersionId") or "").strip()
    extra = str(target.get("dataExtraUrl") or "").strip().strip("/")

    for raw in (data_url, href):
        resolved = _safe_download_url(raw, history_url)
        if not resolved:
            continue
        parsed = urlparse(resolved)
        if parsed.scheme != "https" or not _is_uptodown_host(parsed.hostname or ""):
            continue
        if not _is_generic_uptodown_url(resolved):
            return resolved

    if not version_id or not re.fullmatch(r"[A-Za-z0-9._-]+", version_id):
        return None
    if extra and extra.casefold() != "download":
        return None

    root = _safe_download_url(data_url, history_url) if data_url else history_url
    if not root:
        return None
    parsed_root = urlparse(root)
    if parsed_root.scheme != "https" or not _is_uptodown_host(parsed_root.hostname or ""):
        return None

    path = parsed_root.path.rstrip("/")
    if path.endswith("/versions"):
        path = path[: -len("/versions")]
    if path.endswith("/download"):
        path = path[: -len("/download")]
    if not path.endswith("/android"):
        return None
    return f"{parsed_root.scheme}://{parsed_root.netloc}{path}/download/{version_id}"


def _direct_url_from_target(target: dict, page_url: str) -> str | None:
    """Return only a concrete Uptodown CDN file URL from a rendered target."""
    values = [
        str(target.get("dataUrl") or ""),
        str(target.get("href") or ""),
    ]
    onclick = str(target.get("onclick") or "")
    if onclick:
        match = re.search(r"(?:https?://[^'\"\s)]+|/dwn/[^'\"\s)]+)", onclick)
        if match:
            values.append(match.group(0))

    for raw in values:
        direct = _safe_download_url(raw, page_url)
        if direct and _is_direct_uptodown_file_url(direct):
            return direct
    return None


def _cookies_as_header(driver) -> dict[str, str]:
    cookies = []
    for cookie in driver.get_cookies():
        name = str(cookie.get("name", "")).strip()
        value = str(cookie.get("value", "")).strip()
        if name and value:
            cookies.append(f"{name}={value}")
    headers = {
        "Referer": driver.current_url,
        "User-Agent": driver.execute_script("return navigator.userAgent"),
    }
    if cookies:
        headers["Cookie"] = "; ".join(cookies)
    return headers


def _wait_for_normal_page(driver, timeout: float = 12.0) -> None:
    """Allow ordinary JS rendering, but never solve a CAPTCHA."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        html = driver.page_source or ""
        if not _challenge_present(driver.title or "", html):
            return
        time.sleep(1.0)
    raise BrowserFallbackError(
        f"interactive browser challenge persisted at {utils.safe_url_for_log(driver.current_url)}"
    )


def _find_version_target(driver, aliases: tuple[str, ...]):
    """Find an exact short version label and return its nearest release card."""
    script = r"""
const aliases = arguments[0].map(v => String(v).trim().toLowerCase()).filter(Boolean);
function norm(text) { return String(text || '').replace(/\s+/g, ' ').trim().toLowerCase(); }
function containsAlias(text, v) {
  let from = 0;
  for (;;) {
    const idx = text.indexOf(v, from);
    if (idx < 0) return false;
    const before = idx > 0 ? text.charAt(idx - 1) : '';
    const after = idx + v.length < text.length ? text.charAt(idx + v.length) : '';
    if (!/[0-9a-z]/.test(before) && !/[0-9a-z]/.test(after)) return true;
    from = idx + 1;
  }
}
function matches(text) {
  if (!text || text.length > 120) return false;
  return aliases.some(v => containsAlias(text, v));
}
const nodes = Array.from(document.querySelectorAll('.version,[class*="version"],span,div,p,strong,b'));
for (const node of nodes) {
  const text = norm(node.innerText || node.textContent);
  if (!matches(text)) continue;
  let card = node;
  for (let depth = 0; card && depth < 7; depth++, card = card.parentElement) {
    if (card.getAttribute) {
      const versionId = card.getAttribute('data-version-id') || '';
      const dataUrl = card.getAttribute('data-url') || card.getAttribute('data-href') || '';
      const extraUrl = card.getAttribute('data-extra-url') || '';
      const href = card.getAttribute('href') || card.href || '';
      const onclick = card.getAttribute('onclick') || '';
      if (versionId) {
        return {dataVersionId: String(versionId), dataExtraUrl: String(extraUrl), dataUrl: String(dataUrl), href: String(href), onclick: String(onclick), raw: String(dataUrl || href), text};
      }
    }
    const candidates = [card, ...Array.from(card.querySelectorAll ? card.querySelectorAll('a[href],[data-url],[data-href],button[data-url]') : [])];
    for (const candidate of candidates) {
      if (!candidate.getAttribute) continue;
      const dataUrl = candidate.getAttribute('data-url') || candidate.getAttribute('data-href') || '';
      const href = candidate.getAttribute('href') || candidate.href || '';
      const onclick = candidate.getAttribute('onclick') || '';
      const raw = dataUrl || href;
      if (!raw) continue;
      const lower = String(raw).toLowerCase();
      if (/\/download\/[^/?#]+/.test(lower) || lower.includes('dw.uptodown.com/dwn/') || lower.startsWith('/dwn/')) {
        return {dataVersionId: '', dataExtraUrl: '', dataUrl: String(dataUrl), href: String(href), onclick: String(onclick), raw: String(raw), text};
      }
    }
  }
  return {dataVersionId: '', dataExtraUrl: '', dataUrl: '', href: '', onclick: '', raw: '', text};
}
return null;
"""
    return driver.execute_script(script, list(aliases))


def _click_exact_version_target(driver, aliases: tuple[str, ...]) -> bool:
    script = r"""
const aliases = arguments[0].map(v => String(v).trim().toLowerCase()).filter(Boolean);
function norm(text) { return String(text || '').replace(/\s+/g, ' ').trim().toLowerCase(); }
function containsAlias(text, v) {
  let from = 0;
  for (;;) {
    const idx = text.indexOf(v, from);
    if (idx < 0) return false;
    const before = idx > 0 ? text.charAt(idx - 1) : '';
    const after = idx + v.length < text.length ? text.charAt(idx + v.length) : '';
    if (!/[0-9a-z]/.test(before) && !/[0-9a-z]/.test(after)) return true;
    from = idx + 1;
  }
}
function matches(text) {
  if (!text || text.length > 120) return false;
  return aliases.some(v => containsAlias(text, v));
}
for (const node of document.querySelectorAll('.version,[class*="version"],span,div,p,strong,b')) {
  if (!matches(norm(node.innerText || node.textContent))) continue;
  let card = node;
  for (let depth = 0; card && depth < 7; depth++, card = card.parentElement) {
    const clickable = card.matches && card.matches('a,button,[role="button"]') ? card :
      (card.querySelector && card.querySelector('a[href],button,[role="button"]'));
    if (clickable) { clickable.click(); return true; }
  }
}
return false;
"""
    return bool(driver.execute_script(script, list(aliases)))


def _expand_version_history(driver, aliases: tuple[str, ...], rounds: int = 10):
    """Boundedly expand lazy-loaded history until the exact version appears."""
    previous_height = -1
    stagnant = 0
    for _ in range(rounds):
        target = _find_version_target(driver, aliases)
        if target:
            return target
        state = driver.execute_script(
            r"""
const before = document.body ? document.body.scrollHeight : 0;
window.scrollTo(0, before);
const labels = ['load more','show more','see more','more versions','older versions','more','もっと見る'];
let clicked = false;
for (const el of document.querySelectorAll('button,a,[role="button"]')) {
  const text = String(el.innerText || el.textContent || '').replace(/\s+/g,' ').trim().toLowerCase();
  if (!text || !labels.some(v => text === v || text.startsWith(v + ' '))) continue;
  const rect = el.getBoundingClientRect();
  if (rect.width <= 0 || rect.height <= 0) continue;
  el.click(); clicked = true; break;
}
return {height: before, clicked};
"""
        ) or {}
        time.sleep(0.8)
        _wait_for_normal_page(driver, timeout=4.0)
        height = int(state.get("height") or 0)
        if not state.get("clicked") and height == previous_height:
            stagnant += 1
            if stagnant >= 2:
                break
        else:
            stagnant = 0
        previous_height = height
    return _find_version_target(driver, aliases)


def _find_download_target(driver):
    script = r"""
const selectors = [
  '#detail-download-button',
  '[data-url*="/dwn/"]',
  'a[href*="dw.uptodown.com/dwn/"]',
  'button[data-url]',
  'a[data-url]'
];
for (const selector of selectors) {
  for (const el of document.querySelectorAll(selector)) {
    const dataUrl = el.getAttribute('data-url') || el.getAttribute('data-href') || '';
    const href = el.href || el.getAttribute('href') || '';
    const onclick = el.getAttribute('onclick') || '';
    if (dataUrl || href || onclick) return {dataUrl, href, onclick};
  }
}
return null;
"""
    return driver.execute_script(script)


# Serializes real-browser renders. Parallel metadata probes can call
# into this module concurrently; unserialized renders race Chrome
# profile locks and multiply the burst that triggers bot protection.
# The apkmirror-side lock alone cannot cover these entry points because
# non-apkmirror callers never take it. An RLock: public entry points may
# nest (a resolver driving a page fetch) without deadlocking.
_RENDER_LOCK = threading.RLock()


def _serialized_render(function):
    """Run a public render entry point under :data:`_RENDER_LOCK`."""

    @functools.wraps(function)
    def wrapper(*args, **kwargs):
        with _RENDER_LOCK:
            return function(*args, **kwargs)

    return wrapper


def _quit_browser(browser) -> None:
    """Quit a webdriver with a deadline and a process-level fallback.

    A bare ``browser.quit()`` in a ``finally`` can block for minutes on
    a hung driver (or raise over the real result), turning a download
    failure into a stalled build. Quit on a side thread with a bounded
    wait; on timeout or error, kill the driver's service process.
    """
    if browser is None:
        return

    def _attempt_quit() -> None:
        try:
            browser.quit()
        except Exception:
            pass

    thread = threading.Thread(target=_attempt_quit, daemon=True)
    thread.start()
    thread.join(timeout=15)
    if not thread.is_alive():
        return
    logging.warning("Browser quit timed out; killing the driver process")
    try:
        process = getattr(getattr(browser, "service", None), "process", None)
        if process is not None:
            process.kill()
    except Exception as error:
        logging.warning("Could not kill hung browser process: %s", error)


def _new_driver():
    try:
        from selenium import webdriver
        from selenium.webdriver.chrome.options import Options
        from selenium.webdriver.chrome.service import Service
    except ImportError as error:
        raise BrowserFallbackError("selenium Python package is not installed") from error

    chrome, driver = _driver_paths()
    if not chrome or not driver:
        raise BrowserFallbackError(
            f"runner Chrome/ChromeDriver not found (chrome={bool(chrome)}, driver={bool(driver)})"
        )

    options = Options()
    options.binary_location = chrome
    for argument in (
        "--headless=new",
        "--no-sandbox",
        "--disable-dev-shm-usage",
        "--disable-gpu",
        "--window-size=1365,1600",
        "--lang=en-US",
    ):
        options.add_argument(argument)
    # Opt-in persistent browser profile (default: unchanged ephemeral
    # profile). When MORPHE_BROWSER_PROFILE_DIR points at a directory,
    # cookies/state from earlier local runs are reused — e.g. a
    # bot-protection clearance obtained when a page once rendered, or
    # state left by a session the user themselves drove in that profile.
    # Only enable it for serial local runs: Chrome refuses to share one
    # user-data-dir between concurrent drivers, and CI runners are
    # ephemeral anyway.
    profile_dir = os.environ.get("MORPHE_BROWSER_PROFILE_DIR", "").strip()
    if profile_dir:
        options.add_argument(f"--user-data-dir={profile_dir}")
    options.add_experimental_option(
        "prefs",
        {
            "profile.default_content_setting_values.notifications": 2,
            "profile.managed_default_content_settings.images": 2,
        },
    )
    service = Service(executable_path=driver)
    browser = webdriver.Chrome(service=service, options=options)
    browser.set_page_load_timeout(30)
    browser.set_script_timeout(15)
    return browser


def _uptodown_names(app_name: str, package: str) -> list[str]:
    loaded = providers.load_config(app_name, "uptodown")
    config = loaded or {
        "package": package,
        "name": app_name.replace("_", "-").replace(" ", "-"),
    }
    module = providers.MODULES.get("uptodown")
    generator = getattr(module, "generate_possible_uptodown_names", None)
    names = generator(config) if generator else [str(config.get("name", ""))]
    names = list(
        dict.fromkeys(str(name).strip() for name in names if str(name).strip())
    )
    # A hand-maintained config file names the one slug that is known to
    # exist for this app. Guarantee it is tried first (the resolve loop
    # walks it across every locale before any generated variant), instead
    # of relying on the generator's incidental ordering.
    configured = str(config.get("name", "")).strip() if loaded else ""
    if configured:
        names = [configured, *[name for name in names if name != configured]]
    return names


@_serialized_render
def resolve_uptodown_download(
    app_name: str,
    package: str,
    candidate: VersionCandidate,
) -> BrowserDownload:
    """Render Uptodown history and resolve only the requested release."""
    aliases = tuple(dict.fromkeys(candidate.aliases("uptodown")))
    names = _uptodown_names(app_name, package)
    if not names:
        raise BrowserFallbackError("no Uptodown slug candidates configured")

    browser = _new_driver()
    errors: list[str] = []
    blocked_locales: set[str] = set()
    blocked_hosts: set[str] = set()
    render_attempts = 0
    cap_reached = False
    try:
        for slug in names:
            if cap_reached:
                break
            for locale in _UPTODOWN_LOCALES:
                host = f"{slug}.{locale}.uptodown.com"
                if locale in blocked_locales or host in blocked_hosts:
                    # A confirmed bot challenge will not clear by trying
                    # more slugs under the same locale/host; skip it and
                    # keep the render budget for untested locales.
                    logging.info(
                        "⏭️ browser fallback: skipping %s (bot challenge already confirmed there)",
                        host,
                    )
                    continue
                if render_attempts >= _MAX_UPTODOWN_RENDER_ATTEMPTS:
                    errors.append(
                        f"render attempt cap ({_MAX_UPTODOWN_RENDER_ATTEMPTS}) reached; "
                        "remaining Uptodown slug/locale candidates skipped"
                    )
                    cap_reached = True
                    break
                render_attempts += 1
                versions_url = f"https://{host}/android/versions"
                try:
                    logging.info(
                        "🌐 browser fallback: rendering Uptodown history for %s via %s",
                        app_name,
                        utils.safe_url_for_log(versions_url),
                    )
                    browser.get(versions_url)
                    _wait_for_normal_page(browser)
                    if not _is_uptodown_host(urlparse(browser.current_url).hostname or ""):
                        raise BrowserFallbackError("browser left the Uptodown domain")

                    target = _expand_version_history(browser, aliases)
                    if not target:
                        errors.append(
                            f"{slug}.{locale}: requested version not present after bounded history expansion"
                        )
                        continue

                    direct = _direct_url_from_target(target, browser.current_url)
                    if direct:
                        return BrowserDownload(
                            direct, _cookies_as_header(browser), "browser-uptodown"
                        )

                    page_url = _version_target_page_url(target, browser.current_url)
                    if page_url:
                        browser.get(page_url)
                    else:
                        if not _click_exact_version_target(browser, aliases):
                            errors.append(
                                f"{slug}.{locale}: exact version card had no release-specific link"
                            )
                            continue

                    _wait_for_normal_page(browser)
                    time.sleep(0.5)
                    if _is_generic_uptodown_url(browser.current_url):
                        errors.append(
                            f"{slug}.{locale}: exact history navigation fell back to current download page"
                        )
                        continue

                    target = _find_download_target(browser)
                    if not target:
                        errors.append(
                            f"{slug}.{locale}: rendered release page had no direct CDN download target"
                        )
                        continue
                    direct = _direct_url_from_target(target, browser.current_url)
                    if not direct:
                        errors.append(
                            f"{slug}.{locale}: release page did not expose an Uptodown CDN file URL"
                        )
                        continue
                    logging.info(
                        "✓ browser fallback resolved %s %s from exact Uptodown history card",
                        app_name,
                        candidate.describe(),
                    )
                    return BrowserDownload(
                        direct, _cookies_as_header(browser), "browser-uptodown"
                    )
                except Exception as error:
                    errors.append(
                        f"{slug}.{locale}: {type(error).__name__}: {utils.safe_text_for_log(error)}"
                    )
                    if _is_challenge_failure(error):
                        # Confirmed bot challenge: never spend another
                        # render on this locale or host in this lookup.
                        blocked_locales.add(locale)
                        blocked_hosts.add(host)
                        try:
                            current_host = urlparse(
                                browser.current_url or ""
                            ).hostname
                        except Exception:
                            # A dead driver session must not mask the
                            # original challenge failure or abort the
                            # remaining slug/locale candidates.
                            current_host = None
                        if current_host:
                            blocked_hosts.add(current_host.casefold())
                        logging.warning(
                            "🚫 browser fallback: bot challenge confirmed at %s; "
                            "locale %s will not be retried",
                            host,
                            locale,
                        )
    finally:
        _quit_browser(browser)

    # Keep every candidate's error: dropping whole entries by count hid the
    # real failure of the correct slug behind later noise. Bound length per
    # entry instead, so each slug/locale keeps at least its message head.
    detail = "; ".join(
        error if len(error) <= 500 else error[:500] + "…"
        for error in errors
    )
    raise BrowserFallbackError("rendered Uptodown lookup failed: " + detail)


@_serialized_render
def fetch_apkmirror_page(url: str):
    """Render one APKMirror page in a real browser.

    Returns ``(soup, raw_html, final_url)`` — the same triple the HTTP
    flow in :mod:`src.apkmirror` works with, so callers can validate a
    browser-rendered page with exactly the same version/package checks.
    This is the entry point the HTTP provider falls back to when
    APKMirror serves it an interactive bot-protection page: the browser
    renders ordinary public pages (including their JS), while CAPTCHA
    solving remains intentionally unsupported
    (``_wait_for_normal_page`` raises if a challenge persists).
    """
    browser = _new_driver()
    try:
        return _render_apkmirror_page(browser, url)
    finally:
        _quit_browser(browser)


def _apkmirror_config(app_name: str, package: str) -> dict:
    """Best APKMirror config for browser discovery; never raises.

    Prefers the hand-maintained config file, then any configured app whose
    package matches, then a package-only shell (search discovery only).
    """
    from src import apkmirror

    try:
        loaded = providers.load_config(
            app_name, "apkmirror", allow_synthetic=False
        )
    except ValueError:
        loaded = None
    if loaded:
        return loaded
    found = apkmirror._config_for_package(package)
    if found:
        return found[1]
    return {
        "package": package,
        "name": app_name.replace("_", "-").replace(" ", "-"),
    }


def _render_apkmirror_page(browser, url: str):
    """Render one APKMirror page; return (soup, raw_html, final_url)."""
    from bs4 import BeautifulSoup

    browser.get(url)
    _wait_for_normal_page(browser)
    final_url = browser.current_url or url
    if not _is_apkmirror_host(urlparse(final_url).hostname or ""):
        raise BrowserFallbackError("browser left the APKMirror domain")
    html = browser.page_source or ""
    return BeautifulSoup(html, "html.parser"), html, final_url


def _browser_release_candidate_urls(
    version: str, config: dict
) -> list[str]:
    """Deterministic release URLs for every parent-release spelling."""
    from src import apkmirror

    urls: list[str] = []
    for release_version in apkmirror._release_version_candidates(version):
        url = apkmirror._configured_release_url(release_version, config)
        if url and url not in urls:
            urls.append(url)
    return urls


def _browser_discover_release(
    browser,
    version: str,
    app_name: str,
    config: dict,
    errors: list[str],
) -> str | None:
    """Find a release page URL with rendered pages.

    Mirrors the HTTP flow's order (configured release URL, app page, then
    package/name search) but renders each page in the browser, because
    APKMirror's bot protection is path-dependent: one blocked path does
    not imply the others are blocked too.
    """
    from src import apkmirror

    def release_matches(url: str) -> str | None:
        try:
            _, html, final_url = _render_apkmirror_page(browser, url)
        except Exception as error:
            errors.append(
                f"release probe {utils.safe_url_for_log(url)}: "
                f"{type(error).__name__}: {utils.safe_text_for_log(error)}"
            )
            return None
        # Same identity checks as the HTTP flow's _validated_release_url:
        # the full variant version and the package ID must appear on the
        # rendered page before the URL is trusted.
        if not apkmirror._version_matches(html, version):
            errors.append(f"release probe {final_url}: version not present")
            return None
        package = str(config.get("package") or "")
        if package and package not in html:
            errors.append(f"release probe {final_url}: package not present")
            return None
        return final_url

    for url in _browser_release_candidate_urls(version, config):
        found = release_matches(url)
        if found:
            logging.info(
                "🌐 browser fallback: APKMirror release resolved directly: %s",
                utils.safe_url_for_log(found),
            )
            return found

    discovery_urls: list[str] = []
    app_url = apkmirror._configured_app_url(config)
    if app_url:
        discovery_urls.append(app_url)
    queries = [
        " ".join(value for value in (config.get("package"), version) if value),
        " ".join(value for value in (config.get("name"), version) if value),
    ]
    for query in dict.fromkeys(value for value in queries if value):
        discovery_urls.append(apkmirror._search_url(query))

    for url in discovery_urls:
        try:
            soup, _, _ = _render_apkmirror_page(browser, url)
        except Exception as error:
            errors.append(
                f"discovery {utils.safe_url_for_log(url)}: "
                f"{type(error).__name__}: {utils.safe_text_for_log(error)}"
            )
            continue
        links = apkmirror._release_links(soup, version)
        if not links:
            errors.append(
                f"discovery {utils.safe_url_for_log(url)}: no release link "
                f"for {version}"
            )
            continue
        chosen = max(
            links, key=lambda item: apkmirror._score_release_link(item, config)
        )
        found = release_matches(chosen[0])
        if found:
            logging.info(
                "🌐 browser fallback: APKMirror release discovered: %s",
                utils.safe_url_for_log(found),
            )
            return found
    return None


@_serialized_render
def resolve_apkmirror_download(
    app_name: str,
    package: str,
    candidate: VersionCandidate,
) -> BrowserDownload:
    """Render APKMirror pages and resolve only the requested release.

    Last resort for when the direct HTTP provider was bot-blocked: the
    rendered DOM is parsed with the exact same selectors the HTTP flow
    uses (release links, variant rows, keyed download page), so both
    routes agree on which build a version refers to.
    """
    from src import apkmirror

    config = _apkmirror_config(app_name, package)
    version = apkmirror._clean_version(candidate.name)
    browser = _new_driver()
    errors: list[str] = []
    try:
        release_url = _browser_discover_release(
            browser, version, app_name, config, errors
        )
        if not release_url:
            raise BrowserFallbackError(
                "no APKMirror release page found for "
                f"{app_name} {candidate.describe()}"
            )

        soup, html, _ = _render_apkmirror_page(browser, release_url)
        if not apkmirror._version_matches(html, version):
            raise BrowserFallbackError(
                "rendered APKMirror release page does not contain "
                "the requested variant version"
            )
        if package and package not in html:
            raise BrowserFallbackError(
                "rendered APKMirror release page does not contain "
                f"the requested package '{package}'"
            )

        target_arch = str(config.get("arch") or "universal")
        variant_url = apkmirror._select_variant(
            soup, version, config, target_arch, candidate=candidate
        )
        if not variant_url:
            raise BrowserFallbackError(
                "rendered APKMirror release contains no compatible "
                "downloadable variant"
            )

        soup, _, final_page_url = _render_apkmirror_page(browser, variant_url)
        # On some layouts the variant page is already the final keyed page.
        final_url = apkmirror._direct_link_url(soup, final_page_url)
        if not final_url:
            keyed_url = apkmirror._keyed_page_url(soup, final_page_url)
            if not keyed_url:
                raise BrowserFallbackError(
                    "rendered APKMirror variant page has no download button"
                )
            soup, _, keyed_final_url = _render_apkmirror_page(
                browser, keyed_url
            )
            final_url = apkmirror._final_link_url(soup, keyed_final_url)
            if not final_url:
                raise BrowserFallbackError(
                    "rendered APKMirror keyed page has no final download link"
                )

        if not _is_apkmirror_host(urlparse(final_url).hostname or ""):
            raise BrowserFallbackError(
                "APKMirror download link left the APKMirror domain"
            )
        logging.info(
            "✓ browser fallback resolved %s %s from rendered APKMirror pages",
            app_name,
            candidate.describe(),
        )
        return BrowserDownload(
            final_url, _cookies_as_header(browser), "browser-apkmirror"
        )
    except BrowserFallbackError:
        raise
    except Exception as error:
        errors.append(f"{type(error).__name__}: {utils.safe_text_for_log(error)}")
        raise BrowserFallbackError(
            "rendered APKMirror lookup failed: " + "; ".join(errors)
        ) from error
    finally:
        _quit_browser(browser)


def merge_apk_bundle(bundle: Path, output: Path) -> Path:
    """Merge a split bundle into exactly ``output`` with APKEditor.

    Runs APKEditor with ``-validate-modules``, checks the process exit
    code explicitly, and structurally validates the merged result
    before returning it. Any failure removes the partial output and
    raises :class:`BrowserFallbackError`. This is the single merge
    implementation shared by the browser download path
    and the build pipeline
    (``src.__main__._merge_bundle_with_apkeditor``).
    """
    from src import apk_validation, downloader, run_budget

    # Audit A-Min-R2: the merge intersects with the run budget —
    # timeout is min(180 s default, remaining budget); an exhausted
    # budget refuses to start instead of running unbounded.
    def _merge_timeout() -> float:
        remaining = run_budget.run_remaining()
        if remaining is None:
            return 180
        if remaining <= 0:
            raise BrowserFallbackError(
                "download run budget exhausted; refusing to start APKEditor merge"
            )
        return min(180, remaining)

    _merge_timeout()  # refuse early when the budget is already gone
    editor = downloader.download_apkeditor()
    # Audit A-Min-R3: the fetch above also consumed budget (it is
    # capped by the same budget, but its duration shifts the merge's
    # effective deadline).  Recompute the remaining budget AFTER the
    # fetch so the merge timeout is anchored at merge start.
    timeout = _merge_timeout()
    # Hash-bind the verified container to the merge input at merge
    # start: the bytes merged must be the bytes the identity/signer
    # gate verified, unchanged through the merge.
    try:
        bundle_digest = _sha256_file(bundle)
    except OSError as error:
        raise BrowserFallbackError(
            f"split bundle unreadable before merge: {bundle}: {error}"
        ) from error
    output.parent.mkdir(parents=True, exist_ok=True)
    output.unlink(missing_ok=True)
    try:
        result = subprocess.run(
            [
                "java",
                "-jar",
                str(editor),
                "m",
                "-i",
                str(bundle),
                "-o",
                str(output),
                "-f",
                "-validate-modules",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        output.unlink(missing_ok=True)
        raise BrowserFallbackError(
            f"APKEditor merge timed out after {timeout:g}s"
        ) from None
    if result.returncode != 0 or not output.is_file():
        output.unlink(missing_ok=True)
        raise BrowserFallbackError(
            "APKEditor could not merge the split bundle: "
            + utils.safe_text_for_log((result.stdout or "")[-1200:])
        )
    try:
        apk_validation.assert_valid_apk_archive(output)
    except Exception:
        output.unlink(missing_ok=True)
        raise
    # HQ-H-10: content preservation.  Structural validation only proves
    # the output is *an* APK; compare its patch-critical entries (DEX
    # count, resources.arsc, ABI lib sets) against the source bundle so
    # a merge that silently dropped a split's DEX/resources/libs fails
    # here instead of shipping.
    try:
        baseline = apk_validation.entry_profile(bundle)
    except Exception as error:
        # Fail closed (2026-12-27): an unreadable baseline means
        # content preservation cannot be proven; merging anyway
        # would ship an unverified archive.
        output.unlink(missing_ok=True)
        raise BrowserFallbackError(
            f"merge content-preservation baseline unreadable for {bundle}: {error}"
        ) from error
    try:
        apk_validation.validate_entries_preserved(baseline, output)
    except Exception as error:
        output.unlink(missing_ok=True)
        raise BrowserFallbackError(
            f"APKEditor merge lost bundle content: {error}"
        ) from error
    # HQ-M-07: verify the merged output's identity against the bundle
    # BEFORE any caller deletes the original bundle.
    try:
        verify_merged_identity(bundle, output)
    except Exception:
        output.unlink(missing_ok=True)
        raise
    if _sha256_file(bundle) != bundle_digest:
        output.unlink(missing_ok=True)
        raise BrowserFallbackError(
            "split bundle changed during merge; merged output discarded"
        )
    return output


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_merged_identity(bundle: Path, output: Path) -> None:
    """Fail when the merged APK is not the bundle's app (HQ-M-07).

    Compares package + versionName + versionCode read from the bundle
    container against the merged output.  Fail-closed (2026-12-27):
    when identity tooling cannot read either side, or the container
    carries no versionCode to compare, the merged output is rejected
    -- an unreadable identity proves nothing.
    """
    from src import apk_identity

    try:
        expected = apk_identity.read_identity(bundle)
        actual = apk_identity.read_identity(output)
    except Exception as error:
        raise BrowserFallbackError(
            f"merged identity verification could not read {bundle} / "
            f"{output}: {error}"
        ) from error
    if not expected.version_code:
        raise BrowserFallbackError(
            f"split bundle {bundle} carries no versionCode; merged "
            "identity cannot be proven"
        )
    mismatches = []
    if actual.package_name != expected.package_name:
        mismatches.append(
            f"package {actual.package_name} != {expected.package_name}"
        )
    if actual.version_name != expected.version_name:
        mismatches.append(
            f"versionName {actual.version_name} != {expected.version_name}"
        )
    if actual.version_code != expected.version_code:
        mismatches.append(
            f"versionCode {actual.version_code} != {expected.version_code}"
        )
    if mismatches:
        raise BrowserFallbackError(
            "merged APK identity does not match its source bundle: "
            + "; ".join(mismatches)
        )


def assert_apk_or_bundle(path: Path) -> Path:
    """Return ``path`` unchanged when it is a plain APK or split bundle.

    Download routes must NOT merge split bundles before the identity
    gate: merging rewrites the archive and destroys the original
    v2/v3 signature, so the signer gate then rejects a genuine
    download (gmail/bearinmindcat, 2026-12-26).  The container is
    identity/signer-verified as-is by the caller's gate, and merging
    happens only afterwards in the patch pipeline
    (``src.__main__``), which re-verifies the merged identity.
    """
    from src import apk_validation

    try:
        apk_validation.assert_valid_apk_archive(path)
        return path
    except Exception as original_error:
        if not zipfile.is_zipfile(path):
            raise BrowserFallbackError(
                "download was neither an APK nor an APK bundle"
            ) from original_error
        with zipfile.ZipFile(path) as archive:
            apk_members = [
                name for name in archive.namelist() if name.casefold().endswith(".apk")
            ]
        if not apk_members:
            raise BrowserFallbackError(
                "downloaded ZIP contained no APK modules"
            ) from original_error
    return path


def download_candidate(
    app_name: str,
    package: str,
    candidate: VersionCandidate,
    output_dir: Path | None = None,
) -> Path:
    """Discover with Chrome, download through hardened HTTP, normalize bundles."""
    # Route order follows the app's download_priority (primary promotion
    # and metadata exclusions already applied): APKMirror's direct HTTP
    # provider is bot-blocked from datacenter IPs but its pages render in
    # a real browser, and an APKMirror-primary app must reach it before
    # spending attempts on Uptodown's challenge-prone pages.
    resolvers = {
        "uptodown": resolve_uptodown_download,
        "apkmirror": resolve_apkmirror_download,
    }
    ordered = [
        provider
        for provider in providers.download_priority(app_name)
        if provider in resolvers
    ]
    # The tail append may only re-add routes that download_priority
    # ranked below the resolvers it returned -- never a provider the
    # app metadata excluded (download_priority already strips those,
    # so anything missing from it because of an exclusion must stay
    # missing here).
    excluded = set(providers.excluded_providers(app_name))
    ordered += [
        provider
        for provider in ("uptodown", "apkmirror")
        if provider in resolvers
        and provider not in ordered
        and provider not in excluded
    ]
    errors: list[str] = []
    spec = None
    for provider in ordered:
        try:
            spec = resolvers[provider](app_name, package, candidate)
            break
        except BrowserFallbackError as error:
            errors.append(f"{provider}: {error}")
            logging.warning(
                "⚠️  browser fallback: %s discovery failed for %s; "
                "trying the next route",
                provider,
                app_name,
            )
    if spec is None:
        raise BrowserFallbackError(
            "browser discovery failed on all routes: " + "; ".join(errors)
        )
    from src import downloader

    path = downloader.download_resource(
        spec.url,
        headers=spec.headers,
        validate_apk=False,
    )
    path = assert_apk_or_bundle(path)
    if output_dir and path.parent.resolve() != output_dir.resolve():
        output_dir.mkdir(parents=True, exist_ok=True)
        target = output_dir / path.name
        if target.resolve() != path.resolve():
            shutil.move(str(path), str(target))
            path = target
    return path
