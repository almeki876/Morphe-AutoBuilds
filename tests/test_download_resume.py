"""Range-resume behaviour of src/downloader.py::download_resource.

A failed or interrupted download used to delete its partial file, so
every retry (and every later run) re-downloaded hundreds of MB from
byte zero. The partial file now has a deterministic name, survives a
failed attempt, and is resumed with a Range request.

AO-SRC-02 / AO-X-06 / AO-X-07: the part file is bound to its resource
by a sidecar (URL + validator). A resume requires the sidecar to
match, sends If-Range, and only trusts a 206 whose Content-Range
starts exactly at the resume offset; a 416 or any identity mismatch
discards the part and restarts, and a complete-but-invalid download
deletes the part instead of 416-looping forever.
"""

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import requests

from src import downloader


class _Response:
    """A requests-shaped stub.

    Unlike the previous single-chunk stub, ``iter_content`` honours
    ``chunk_size`` exactly as ``requests`` does -- a multi-MB body
    arrives as many chunks, never as one giant yield -- and
    ``raise_for_status`` raises ``requests.HTTPError`` for 4xx/5xx
    statuses exactly as ``requests`` does.
    """

    def __init__(
        self,
        body: bytes,
        status_code: int = 200,
        url: str = "https://example.invalid/app.apk",
        headers: dict | None = None,
    ):
        self._body = body
        self.status_code = status_code
        self.url = url
        self.headers = {"content-length": str(len(body))}
        if headers:
            self.headers.update(headers)
        self.chunk_sizes_seen: list[int] = []
        self.chunks_yielded = 0

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise requests.HTTPError(
                f"{self.status_code} Client Error for url: {self.url}",
                response=self,
            )

    def iter_content(self, chunk_size: int):
        self.chunk_sizes_seen.append(chunk_size)
        for offset in range(0, len(self._body), chunk_size):
            self.chunks_yielded += 1
            yield self._body[offset : offset + chunk_size]

    def close(self) -> None:
        pass


def _pattern_body(size: int) -> bytes:
    """Deterministic multi-chunk body of exactly ``size`` bytes."""
    block = b"0123456789abcdef"
    return (block * (size // len(block) + 1))[:size]


def _write_part(directory: str, body: bytes, validator: str | None = '"v1"') -> Path:
    target = Path(directory) / "app.apk"
    part = Path(directory) / ".app.apk.part"
    part.write_bytes(body)
    Path(f"{part}.meta.json").write_text(
        json.dumps(
            {"url": "https://example.invalid/app.apk", "validator": validator}
        ),
        encoding="utf-8",
    )
    return target


class DownloadResumeTests(unittest.TestCase):
    def test_resume_appends_to_existing_part(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            target = _write_part(directory, b"hello ")
            part = Path(directory) / ".app.apk.part"
            seen_headers: list[dict] = []

            def fake_get(url, **kwargs):
                seen_headers.append(kwargs.get("headers") or {})
                return _Response(
                    b"world",
                    status_code=206,
                    headers={
                        "content-range": "bytes 6-10/11",
                        "etag": '"v1"',
                    },
                )

            with mock.patch(
                "src.downloader.utils.cf_aware_get", side_effect=fake_get
            ):
                result = downloader.download_resource(
                    "https://example.invalid/app.apk",
                    name=str(target),
                    validate_apk=False,
                )

            self.assertEqual(result, target)
            self.assertEqual(target.read_bytes(), b"hello world")
            self.assertFalse(part.exists())
            self.assertFalse(Path(f"{part}.meta.json").exists())
            self.assertEqual(seen_headers[0].get("Range"), "bytes=6-")
            self.assertEqual(seen_headers[0].get("If-Range"), '"v1"')

    def test_resume_never_splices_a_changed_resource(self) -> None:
        # Part holds the head of resource A; the server now serves
        # resource B (same URL, new ETag). The output must be B
        # exactly, never A's head spliced onto B's tail.
        resource_b = b"brand-new-body"
        with tempfile.TemporaryDirectory() as directory:
            target = _write_part(directory, b"stale-head-", validator='"v1"')
            calls: list[dict] = []

            def fake_get(url, **kwargs):
                headers = kwargs.get("headers") or {}
                calls.append(headers)
                if "Range" in headers:
                    return _Response(
                        resource_b[11:],
                        status_code=206,
                        headers={
                            "content-range": f"bytes 11-13/{len(resource_b)}",
                            "etag": '"v2"',
                        },
                    )
                return _Response(resource_b, status_code=200)

            with mock.patch(
                "src.downloader.utils.cf_aware_get", side_effect=fake_get
            ), mock.patch("src.downloader.time.sleep"):
                result = downloader.download_resource(
                    "https://example.invalid/app.apk",
                    name=str(target),
                    validate_apk=False,
                )

            self.assertEqual(result.read_bytes(), resource_b)
            self.assertEqual(len(calls), 2)

    def test_resume_rejects_mismatched_content_range(self) -> None:
        resource = b"0123456789"
        with tempfile.TemporaryDirectory() as directory:
            target = _write_part(directory, b"0123")

            def fake_get(url, **kwargs):
                headers = kwargs.get("headers") or {}
                if "Range" in headers:
                    # Claims a range starting at 0 while a 4-byte part
                    # exists: appending would duplicate the head.
                    return _Response(
                        resource,
                        status_code=206,
                        headers={"content-range": "bytes 0-9/10"},
                    )
                return _Response(resource, status_code=200)

            with mock.patch(
                "src.downloader.utils.cf_aware_get", side_effect=fake_get
            ), mock.patch("src.downloader.time.sleep"):
                result = downloader.download_resource(
                    "https://example.invalid/app.apk",
                    name=str(target),
                    validate_apk=False,
                )
            self.assertEqual(result.read_bytes(), resource)

    def test_http_416_discards_part_and_restarts(self) -> None:
        resource = b"complete-body"
        with tempfile.TemporaryDirectory() as directory:
            target = _write_part(directory, resource)

            def fake_get(url, **kwargs):
                headers = kwargs.get("headers") or {}
                if "Range" in headers:
                    return _Response(b"", status_code=416)
                return _Response(resource, status_code=200)

            with mock.patch(
                "src.downloader.utils.cf_aware_get", side_effect=fake_get
            ), mock.patch("src.downloader.time.sleep"):
                result = downloader.download_resource(
                    "https://example.invalid/app.apk",
                    name=str(target),
                    validate_apk=False,
                )
            self.assertEqual(result.read_bytes(), resource)

    def test_part_without_sidecar_is_not_resumed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "app.apk"
            part = Path(directory) / ".app.apk.part"
            part.write_bytes(b"unbound-prefix")
            seen_headers: list[dict] = []

            def fake_get(url, **kwargs):
                seen_headers.append(kwargs.get("headers") or {})
                return _Response(b"full-body", status_code=200)

            with mock.patch(
                "src.downloader.utils.cf_aware_get", side_effect=fake_get
            ):
                result = downloader.download_resource(
                    "https://example.invalid/app.apk",
                    name=str(target),
                    validate_apk=False,
                )
            self.assertEqual(result.read_bytes(), b"full-body")
            self.assertNotIn("Range", seen_headers[0])

    def test_server_ignoring_range_restarts_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            target = _write_part(directory, b"stale-bytes")

            with mock.patch(
                "src.downloader.utils.cf_aware_get",
                return_value=_Response(b"full-body", status_code=200),
            ):
                result = downloader.download_resource(
                    "https://example.invalid/app.apk",
                    name=str(target),
                    validate_apk=False,
                )

            self.assertEqual(result.read_bytes(), b"full-body")

    def test_failed_attempt_keeps_part_and_sidecar_for_next_resume(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "app.apk"
            part = Path(directory) / ".app.apk.part"

            class Truncated(_Response):
                def iter_content(self, chunk_size: int):
                    yield b"partial-"
                    raise ConnectionError("connection reset")

            with (
                mock.patch(
                    "src.downloader.utils.cf_aware_get",
                    return_value=Truncated(b"", status_code=200),
                ),
                mock.patch("src.downloader.time.sleep"),
            ):
                with self.assertRaises(Exception):
                    downloader.download_resource(
                        "https://example.invalid/app.apk",
                        name=str(target),
                        validate_apk=False,
                    )

            self.assertTrue(part.exists())
            self.assertEqual(part.read_bytes(), b"partial-")
            self.assertTrue(Path(f"{part}.meta.json").exists())

    def test_complete_but_invalid_download_deletes_part(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "app.apk"
            part = Path(directory) / ".app.apk.part"

            with (
                mock.patch(
                    "src.downloader.utils.cf_aware_get",
                    return_value=_Response(b"not-an-apk", status_code=200),
                ),
                mock.patch(
                    "src.downloader.apk_cache.is_valid_apk_archive",
                    return_value=False,
                ),
                mock.patch("src.downloader.time.sleep"),
            ):
                with self.assertRaises(IOError):
                    downloader.download_resource(
                        "https://example.invalid/app.apk",
                        name=str(target),
                        validate_apk=True,
                    )

            self.assertFalse(part.exists())
            self.assertFalse(Path(f"{part}.meta.json").exists())


class StreamingChunkRealismTests(unittest.TestCase):
    def test_multi_mb_body_streams_as_many_128kib_chunks(self) -> None:
        body = _pattern_body(2 * 1024 * 1024 + 12345)
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "app.apk"
            response = _Response(body, headers={"etag": '"v1"'})

            with mock.patch(
                "src.downloader.utils.cf_aware_get", return_value=response
            ):
                result = downloader.download_resource(
                    "https://example.invalid/app.apk",
                    name=str(target),
                    validate_apk=False,
                )

            self.assertEqual(result.read_bytes(), body)
            # Production streams with chunk_size=1024*128; the stub must
            # have been asked for exactly that, repeatedly.
            self.assertTrue(response.chunk_sizes_seen)
            self.assertEqual(
                set(response.chunk_sizes_seen), {1024 * 128}
            )
            self.assertGreater(response.chunks_yielded, 10)

    def test_in_call_retry_resumes_its_own_freshly_truncated_part(
        self,
    ) -> None:
        # C1 resume-of-resume: attempt 1 truncates mid-stream, leaving
        # a fresh .part + sidecar on disk. The in-call retry (attempt
        # 2 of download_resource's own loop) must resume THAT part
        # with a Range request instead of restarting from byte zero
        # or splicing the tail onto the wrong offset.
        full = _pattern_body(300_000)
        partial_len = 100_000
        seen_headers: list[dict] = []

        class Truncated(_Response):
            def iter_content(self, chunk_size: int):
                for offset in range(0, partial_len, chunk_size):
                    yield full[offset : min(offset + chunk_size, partial_len)]
                raise ConnectionError("connection reset mid-stream")

        def fake_get(url, **kwargs):
            headers = kwargs.get("headers") or {}
            seen_headers.append(headers)
            if "Range" in headers:
                start = int(headers["Range"].removeprefix("bytes=").rstrip("-"))
                return _Response(
                    full[start:],
                    status_code=206,
                    headers={
                        "content-range": (
                            f"bytes {start}-{len(full) - 1}/{len(full)}"
                        ),
                        "etag": '"v1"',
                    },
                )
            return Truncated(
                b"",
                status_code=200,
                headers={
                    "content-length": str(len(full)),
                    "etag": '"v1"',
                },
            )

        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "app.apk"
            part = Path(directory) / ".app.apk.part"
            with (
                mock.patch(
                    "src.downloader.utils.cf_aware_get",
                    side_effect=fake_get,
                ),
                mock.patch("src.downloader.time.sleep"),
            ):
                result = downloader.download_resource(
                    "https://example.invalid/app.apk",
                    name=str(target),
                    validate_apk=False,
                )

            self.assertEqual(result.read_bytes(), full)
            self.assertEqual(len(seen_headers), 2)
            self.assertNotIn("Range", seen_headers[0])
            self.assertEqual(
                seen_headers[1].get("Range"), f"bytes={partial_len}-"
            )
            self.assertEqual(seen_headers[1].get("If-Range"), '"v1"')
            self.assertFalse(part.exists())
            self.assertFalse(Path(f"{part}.meta.json").exists())


class ValidatorRealismTests(unittest.TestCase):
    def test_resume_with_last_modified_only_validator(self) -> None:
        # No ETag anywhere: Last-Modified alone is the resume
        # validator (production accepts ETag *or* Last-Modified).
        stamp = "Wed, 01 Jan 2025 00:00:00 GMT"
        with tempfile.TemporaryDirectory() as directory:
            target = _write_part(directory, b"hello ", validator=stamp)
            seen_headers: list[dict] = []

            def fake_get(url, **kwargs):
                seen_headers.append(kwargs.get("headers") or {})
                return _Response(
                    b"world",
                    status_code=206,
                    headers={
                        "content-range": "bytes 6-10/11",
                        "last-modified": stamp,
                    },
                )

            with mock.patch(
                "src.downloader.utils.cf_aware_get", side_effect=fake_get
            ):
                result = downloader.download_resource(
                    "https://example.invalid/app.apk",
                    name=str(target),
                    validate_apk=False,
                )

            self.assertEqual(result.read_bytes(), b"hello world")
            self.assertEqual(seen_headers[0].get("If-Range"), stamp)

    def test_weak_etag_if_range_is_ignored_and_body_restarts(self) -> None:
        # RFC 7233: If-Range with a weak validator MUST be ignored, so
        # a conforming server answers 200 with the full body. The
        # download must be that full body, never the stale part with
        # the tail spliced on.
        full = b"the-complete-current-body"
        with tempfile.TemporaryDirectory() as directory:
            target = _write_part(directory, b"stale-", validator='W/"v1"')
            seen_headers: list[dict] = []

            def fake_get(url, **kwargs):
                headers = kwargs.get("headers") or {}
                seen_headers.append(headers)
                if headers.get("If-Range", "").startswith("W/"):
                    # Server ignores the weak If-Range (and the Range).
                    return _Response(full, status_code=200)
                return _Response(full, status_code=200)

            with mock.patch(
                "src.downloader.utils.cf_aware_get", side_effect=fake_get
            ):
                result = downloader.download_resource(
                    "https://example.invalid/app.apk",
                    name=str(target),
                    validate_apk=False,
                )

            self.assertEqual(result.read_bytes(), full)
            self.assertEqual(seen_headers[0].get("If-Range"), 'W/"v1"')

    def test_realistic_416_with_content_range_star_discards_part(
        self,
    ) -> None:
        # A real 416 carries ``Content-Range: bytes */<total>`` and
        # raise_for_status() raises for it; production inspects the
        # status before calling raise_for_status, discards the part,
        # and the retry restarts from zero.
        resource = b"complete-body"
        with tempfile.TemporaryDirectory() as directory:
            target = _write_part(directory, resource)
            calls: list[dict] = []

            def fake_get(url, **kwargs):
                headers = kwargs.get("headers") or {}
                calls.append(headers)
                if "Range" in headers:
                    return _Response(
                        b"",
                        status_code=416,
                        headers={
                            "content-range": f"bytes */{len(resource)}",
                            "content-length": "0",
                        },
                    )
                return _Response(resource, status_code=200)

            with (
                mock.patch(
                    "src.downloader.utils.cf_aware_get",
                    side_effect=fake_get,
                ),
                mock.patch("src.downloader.time.sleep"),
            ):
                result = downloader.download_resource(
                    "https://example.invalid/app.apk",
                    name=str(target),
                    validate_apk=False,
                )

            self.assertEqual(result.read_bytes(), resource)
            self.assertEqual(len(calls), 2)
            self.assertNotIn("Range", calls[1])

    def test_206_without_any_validator_documents_skipped_mismatch_check(
        self,
    ) -> None:
        # Documenting current production behaviour: when the 206
        # response carries neither ETag nor Last-Modified, the
        # validator-mismatch check in download_resource is silently
        # skipped (there is no response validator to compare), and
        # the resume is trusted on the Content-Range check alone.
        with tempfile.TemporaryDirectory() as directory:
            target = _write_part(directory, b"hello ", validator='"v1"')

            def fake_get(url, **kwargs):
                return _Response(
                    b"world",
                    status_code=206,
                    headers={"content-range": "bytes 6-10/11"},
                )

            with mock.patch(
                "src.downloader.utils.cf_aware_get", side_effect=fake_get
            ):
                result = downloader.download_resource(
                    "https://example.invalid/app.apk",
                    name=str(target),
                    validate_apk=False,
                )

            self.assertEqual(result.read_bytes(), b"hello world")


if __name__ == "__main__":
    unittest.main()
