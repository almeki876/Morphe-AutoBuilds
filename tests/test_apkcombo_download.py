import unittest
from unittest.mock import patch

from src import apkcombo, utils
from src.versioning import VersionCandidate


PACKAGE = "com.example.app"
SLUG = "example-app"
LIST_URL = f"https://apkcombo.com/{SLUG}/{PACKAGE}/old-versions/"
CONFIG = {"name": SLUG, "package": PACKAGE}
DIRECT_URL = "https://dl.dlapk.net/file/signed-token-abc"


class _FakeResponse:
    def __init__(self, content: bytes, url: str, status_code: int = 200, headers=None):
        self.content = content
        self.url = url
        self.status_code = status_code
        self.headers = headers or {"content-type": "text/html; charset=utf-8"}

    def raise_for_status(self) -> None:
        pass

    def close(self) -> None:
        pass


class _FakePlainSession:
    """Stands in for apkcombo._plain_session (page GETs + token POSTs)."""

    def __init__(self, get_router, post_handler):
        self._get_router = get_router
        self._post_handler = post_handler
        self.posts = []

    def get(self, url, headers=None, timeout=None):
        return self._get_router(url)

    def post(self, url, data=None, headers=None, timeout=None, allow_redirects=True):
        self.posts.append({"url": url, "data": data, "headers": headers})
        return self._post_handler(url, data)


def _new_list_page(*rows: str) -> bytes:
    body = "".join(rows)
    return f'<html><body><div class="ak-ver-list">{body}</div></body></html>'.encode()


def _row(data_version: str, href: str, latest: bool = False) -> str:
    cls = "ak-ver-row is-latest" if latest else "ak-ver-row"
    return (
        f'<div class="{cls}" data-version="{data_version}" '
        f'data-min-android="8.0" data-beta="0">'
        f'<a class="ak-ver-row__v" href="{href}">v{data_version}</a>'
        f'<a href="{href}">Download</a></div>'
    )


def _download_page(token: str, arch: str = "arm64-v8a, armeabi-v7a") -> bytes:
    return (
        "<html><body>"
        '<section id="download" class="ak-dlpanel">'
        f'<p class="ak-dlpanel__arch" dir="ltr">{arch}</p>'
        '<form id="nu-download-request" method="post">'
        f'<input type="hidden" name="soqplay_download_file" value="{token}">'
        '<button id="download-button" type="submit">Download</button>'
        "</form></section></body></html>"
    ).encode()


class ApkcomboDownloadTests(unittest.TestCase):
    def setUp(self) -> None:
        utils.clear_blocked_hosts()

    def tearDown(self) -> None:
        utils.clear_blocked_hosts()

    def _run(self, list_page: bytes, page_router, post_handler, call):
        """Run ``call`` with the list page on cf_aware_get and a fake session."""
        session = _FakePlainSession(page_router, post_handler)

        def get_router(url, **kwargs):
            if url == LIST_URL:
                return _FakeResponse(list_page, LIST_URL)
            raise AssertionError(f"unexpected shared GET: {url}")

        with patch.object(utils, "cf_aware_get", side_effect=get_router), patch.object(
            apkcombo, "_plain_session", return_value=session
        ):
            result = call()
        return result, session

    def test_download_link_via_new_markup(self) -> None:
        version_url = f"https://apkcombo.com/{SLUG}/{PACKAGE}/old-versions/7.8.9/"
        list_page = _new_list_page(
            _row("7.8.9", f"/{SLUG}/{PACKAGE}/old-versions/7.8.9/", latest=True)
        )

        def page_router(url):
            if url == version_url:
                return _FakeResponse(_download_page("token-789"), version_url)
            raise AssertionError(f"unexpected page GET: {url}")

        def post_handler(url, data):
            self.assertEqual(url, version_url)
            self.assertEqual(data, {"soqplay_download_file": "token-789"})
            return _FakeResponse(b"", url, 303, {"Location": DIRECT_URL})

        link, _session = self._run(
            list_page,
            page_router,
            post_handler,
            lambda: apkcombo.get_download_link("7.8.9", "example-app", CONFIG),
        )
        self.assertEqual(link, DIRECT_URL)

    def test_download_link_composite_row_matched_by_name_and_token(self) -> None:
        # Nova-style rows: data-version is "90400 (9.0.4)".
        version_url = (
            f"https://apkcombo.com/{SLUG}/{PACKAGE}/old-versions/90400%20%289.0.4%29/"
        )
        href = f"/{SLUG}/{PACKAGE}/old-versions/90400%20%289.0.4%29/"
        list_page = _new_list_page(_row("90400 (9.0.4)", href, latest=True))

        def page_router(url):
            if url == version_url:
                return _FakeResponse(_download_page("token-904"), version_url)
            raise AssertionError(f"unexpected page GET: {url}")

        def post_handler(url, data):
            return _FakeResponse(b"", url, 303, {"Location": DIRECT_URL})

        for version in ("9.0.4", "90400", "90400 (9.0.4)"):
            link, _ = self._run(
                list_page,
                page_router,
                post_handler,
                lambda v=version: apkcombo.get_download_link(v, "example-app", CONFIG),
            )
            self.assertEqual(link, DIRECT_URL, f"version={version}")

    def test_download_link_latest_row_uses_download_apk_page(self) -> None:
        download_url = f"https://apkcombo.com/{SLUG}/{PACKAGE}/download/apk"
        list_page = _new_list_page(
            _row("3.2.1", f"/{SLUG}/{PACKAGE}/download/apk", latest=True)
        )

        def page_router(url):
            if url == download_url:
                return _FakeResponse(_download_page("token-321"), download_url)
            raise AssertionError(f"unexpected page GET: {url}")

        def post_handler(url, data):
            self.assertEqual(url, download_url)
            return _FakeResponse(b"", url, 302, {"Location": DIRECT_URL})

        link, _ = self._run(
            list_page,
            page_router,
            post_handler,
            lambda: apkcombo.get_download_link("3.2.1", "example-app", CONFIG),
        )
        self.assertEqual(link, DIRECT_URL)

    def test_download_link_version_not_listed(self) -> None:
        list_page = _new_list_page(
            _row("7.8.9", f"/{SLUG}/{PACKAGE}/old-versions/7.8.9/", latest=True)
        )

        def page_router(url):  # pragma: no cover - must not be called
            raise AssertionError("page GET must not be attempted")

        def post_handler(url, data):  # pragma: no cover - must not be called
            raise AssertionError("POST must not be attempted")

        with self.assertRaises(ValueError):
            self._run(
                list_page,
                page_router,
                post_handler,
                lambda: apkcombo.get_download_link("1.0.0", "example-app", CONFIG),
            )

    def test_download_link_post_without_redirect_fails(self) -> None:
        version_url = f"https://apkcombo.com/{SLUG}/{PACKAGE}/old-versions/7.8.9/"
        list_page = _new_list_page(
            _row("7.8.9", f"/{SLUG}/{PACKAGE}/old-versions/7.8.9/", latest=True)
        )

        def page_router(url):
            return _FakeResponse(_download_page("token-789"), version_url)

        def post_handler(url, data):
            return _FakeResponse(b"<html/>", url, 200)

        with self.assertRaises(ValueError):
            self._run(
                list_page,
                page_router,
                post_handler,
                lambda: apkcombo.get_download_link("7.8.9", "example-app", CONFIG),
            )

    def test_download_link_post_bot_protection_fails_fast(self) -> None:
        version_url = f"https://apkcombo.com/{SLUG}/{PACKAGE}/old-versions/7.8.9/"
        list_page = _new_list_page(
            _row("7.8.9", f"/{SLUG}/{PACKAGE}/old-versions/7.8.9/", latest=True)
        )

        def page_router(url):
            return _FakeResponse(_download_page("token-789"), version_url)

        def post_handler(url, data):
            return _FakeResponse(b"blocked", url, 403)

        with self.assertRaises(utils.BotProtectionError):
            self._run(
                list_page,
                page_router,
                post_handler,
                lambda: apkcombo.get_download_link("7.8.9", "example-app", CONFIG),
            )
        self.assertIn("apkcombo.com", utils._BLOCKED_HOSTS)

    def test_download_link_retries_with_fresh_token(self) -> None:
        version_url = f"https://apkcombo.com/{SLUG}/{PACKAGE}/old-versions/7.8.9/"
        list_page = _new_list_page(
            _row("7.8.9", f"/{SLUG}/{PACKAGE}/old-versions/7.8.9/", latest=True)
        )
        page_fetches = []

        def page_router(url):
            page_fetches.append(url)
            token = f"token-{len(page_fetches)}"
            return _FakeResponse(_download_page(token), version_url)

        attempts = []

        def post_handler(url, data):
            attempts.append(data["soqplay_download_file"])
            if len(attempts) == 1:
                return _FakeResponse(b"busy", url, 503)
            return _FakeResponse(b"", url, 303, {"Location": DIRECT_URL})

        link, _ = self._run(
            list_page,
            page_router,
            post_handler,
            lambda: apkcombo.get_download_link("7.8.9", "example-app", CONFIG),
        )
        self.assertEqual(link, DIRECT_URL)
        self.assertEqual(attempts, ["token-1", "token-2"])

    def test_download_link_for_candidate_via_new_markup(self) -> None:
        version_url = f"https://apkcombo.com/{SLUG}/{PACKAGE}/old-versions/7.8.9/"
        list_page = _new_list_page(
            _row("7.8.9", f"/{SLUG}/{PACKAGE}/old-versions/7.8.9/", latest=True),
            _row("6.5.4", f"/{SLUG}/{PACKAGE}/old-versions/6.5.4/"),
        )

        def page_router(url):
            if url == version_url:
                return _FakeResponse(_download_page("token-789"), version_url)
            raise AssertionError(f"unexpected page GET: {url}")

        def post_handler(url, data):
            return _FakeResponse(b"", url, 303, {"Location": DIRECT_URL})

        candidate = VersionCandidate(name="7.8.9", raw="7.8.9")
        link, _ = self._run(
            list_page,
            page_router,
            post_handler,
            lambda: apkcombo.get_download_link_for_candidate(
                candidate, "example-app", CONFIG
            ),
        )
        self.assertEqual(link, DIRECT_URL)

    def test_latest_version_via_new_markup(self) -> None:
        list_page = _new_list_page(
            _row("90400 (9.0.4)", f"/{SLUG}/{PACKAGE}/download/apk", latest=True),
            _row("90200 (9.0.2)", f"/{SLUG}/{PACKAGE}/old-versions/90200%20%289.0.2%29/"),
        )

        def get_router(url, **kwargs):
            return _FakeResponse(list_page, LIST_URL)

        with patch.object(utils, "cf_aware_get", side_effect=get_router):
            latest = apkcombo.get_latest_version("example-app", CONFIG)
        self.assertEqual(latest, "9.0.4")

    def test_download_link_legacy_markup_still_works(self) -> None:
        variant_url = f"https://apkcombo.com/{SLUG}/{PACKAGE}/download/phone-7-8-9-apk"
        list_page = (
            "<html><body>"
            f'<a class="ver-item" href="/{SLUG}/{PACKAGE}/download/phone-7-8-9-apk">'
            "Example App 78902 (7.8.9) APK</a>"
            "</body></html>"
        ).encode()
        variant_page = (
            "<html><body>"
            f'<a href="/r2?u={DIRECT_URL}">Download</a>'
            "</body></html>"
        ).encode()

        def get_router(url, **kwargs):
            if url == LIST_URL:
                return _FakeResponse(list_page, LIST_URL)
            if url == variant_url:
                return _FakeResponse(variant_page, variant_url)
            raise AssertionError(f"unexpected GET: {url}")

        with patch.object(utils, "cf_aware_get", side_effect=get_router):
            link = apkcombo.get_download_link("7.8.9", "example-app", CONFIG)
        self.assertEqual(link, DIRECT_URL)


if __name__ == "__main__":
    unittest.main()
