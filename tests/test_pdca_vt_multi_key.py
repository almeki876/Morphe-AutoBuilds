"""Multiple VirusTotal API keys (PDCA P-63).

The secret may hold comma/newline separated keys.  A quota error
rotates to the next key; a single key keeps the historical
backoff-and-retry behaviour; key values never reach logs.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import unittest
from unittest import mock
from urllib.error import HTTPError

from scripts import recover_virustotal_results as recover_module
from scripts.virustotal import VirusTotalClient, VirusTotalError
from src import virustotal_identity
from src.redaction import redact_secrets
from src.virustotal_keys import ApiKeyRing, api_keys_from_env, is_quota_error, parse_api_keys

KEY1 = "aaaa1111bbbb2222cccc3333dddd4444"
KEY2 = "eeee5555ffff6666aaaa7777bbbb8888"
SHA = "a" * 64


class ParseTests(unittest.TestCase):
    def test_comma_newline_and_duplicates(self):
        self.assertEqual(
            parse_api_keys(f"{KEY1},{KEY2}\n{KEY1}\n\n"),
            [KEY1, KEY2],
        )
        self.assertEqual(parse_api_keys(KEY1), [KEY1])
        self.assertEqual(parse_api_keys(""), [])
        self.assertEqual(parse_api_keys(" , \n"), [])
        self.assertEqual(parse_api_keys([KEY1, f"{KEY2},{KEY1}"]), [KEY1, KEY2])

    def test_quota_detection(self):
        self.assertTrue(is_quota_error(429))
        self.assertTrue(is_quota_error(403, "QuotaExceededError"))
        self.assertFalse(is_quota_error(404, "NotFoundError"))
        self.assertFalse(is_quota_error(500, "InternalServerError"))

    def test_ring_rotation_bounded_and_single_key_unchanged(self):
        ring = ApiKeyRing([KEY1, KEY2])
        self.assertEqual(ring.current(), KEY1)
        self.assertEqual(ring.rotate(KEY1), KEY2)
        # No alternative left: not exhausted, caller keeps retrying.
        self.assertIsNone(ring.rotate(KEY2))
        self.assertEqual(ring.current(), KEY2)
        single = ApiKeyRing(KEY1)
        self.assertIsNone(single.rotate(KEY1))
        self.assertEqual(single.current(), KEY1)


class _Response:
    def __init__(self, status_code, payload=None):
        self.status_code = status_code
        self._payload = payload or {}
        self.headers = {}
        self.text = ""

    def json(self):
        return self._payload


class _Session:
    def __init__(self, responses):
        self.responses = list(responses)
        self.keys = []

    def request(self, method, url, **kwargs):
        self.keys.append(kwargs["headers"]["x-apikey"])
        return self.responses.pop(0)


def _client(keys, responses, max_retries=0):
    client = VirusTotalClient(
        keys,
        request_interval=0,
        poll_interval=0,
        analysis_timeout=1,
        max_retries=max_retries,
    )
    session = _Session(responses)
    client._local.session = session
    return client, session


class ScanClientRotationTests(unittest.TestCase):
    def test_429_rotates_to_next_key_without_consuming_retry(self):
        client, session = _client(
            f"{KEY1},{KEY2}",
            [
                _Response(429, {"error": {"code": "QuotaExceededError"}}),
                _Response(200, {"data": {}}),
            ],
            max_retries=0,
        )
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            response = client.request("GET", "https://example.invalid/x")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(session.keys, [KEY1, KEY2])
        self.assertEqual(client.http_request_count, 2)
        self.assertNotIn(KEY1, output.getvalue())
        self.assertNotIn(KEY2, output.getvalue())

    def test_all_keys_quota_fails_closed_bounded(self):
        client, session = _client(
            [KEY1, KEY2],
            [
                _Response(429, {"error": {"code": "QuotaExceededError"}}),
                _Response(429, {"error": {"code": "QuotaExceededError"}}),
            ],
            max_retries=0,
        )
        with contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(VirusTotalError) as caught:
                client.request("GET", "https://example.invalid/x")
        self.assertEqual(session.keys, [KEY1, KEY2])
        self.assertNotIn(KEY1, str(caught.exception))
        self.assertNotIn(KEY2, str(caught.exception))

    def test_single_key_429_keeps_backoff_retry(self):
        client, session = _client(
            KEY1,
            [_Response(429, {}), _Response(200, {"data": {}})],
            max_retries=1,
        )
        with mock.patch("scripts.virustotal.time.sleep"):
            with contextlib.redirect_stdout(io.StringIO()):
                response = client.request("GET", "https://example.invalid/x")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(session.keys, [KEY1, KEY1])


class _Body:
    def __init__(self, payload):
        self._body = json.dumps(payload).encode()
        self.status = 200

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class RecoverRotationTests(unittest.TestCase):
    def test_429_rotates_and_counts_both_requests(self):
        seen = []

        def opener(request, timeout=None):
            key = request.get_header("X-apikey")
            seen.append(key)
            if key == KEY1:
                raise HTTPError(
                    request.full_url, 429, "quota",
                    {"Retry-After": "60"}, io.BytesIO(b"{}"),
                )
            return _Body({"data": {"attributes": {"size": 1}}})

        client = recover_module.VirusTotalLookup(
            f"{KEY1}\n{KEY2}",
            request_interval=0,
            opener=opener,
            sleeper=lambda _s: self.fail("rotation must not sleep"),
        )
        with contextlib.redirect_stdout(io.StringIO()):
            attributes = client.lookup(SHA)
        self.assertEqual(attributes, {"size": 1})
        self.assertEqual(seen, [KEY1, KEY2])
        self.assertEqual(client.request_count, 2)

    def test_single_key_429_waits_and_returns_status(self):
        sleeps = []

        def opener(request, timeout=None):
            raise HTTPError(
                request.full_url, 429, "quota",
                {"Retry-After": "30"}, io.BytesIO(b"{}"),
            )

        client = recover_module.VirusTotalLookup(
            KEY1,
            request_interval=0,
            opener=opener,
            sleeper=sleeps.append,
        )
        with self.assertRaises(RuntimeError):
            client.lookup(SHA)
        self.assertEqual(sleeps, [30.0])
        self.assertEqual(client.request_count, 1)


class IdentityRotationTests(unittest.TestCase):
    def test_429_rotates_to_spare_key(self):
        seen = []

        class Resp:
            status_code = 200

            def json(self):
                return {"data": {"attributes": {"androguard": {
                    "Package": "com.example.app",
                    "AndroidVersionName": "1.0",
                    "AndroidVersionCode": "100",
                }}}}

        def fake_get(url, headers=None, **kwargs):
            seen.append(headers["x-apikey"])
            if headers["x-apikey"] == KEY1:
                raise RuntimeError("HTTP 429 rate limit from virustotal.com")
            return Resp()

        virustotal_identity._RING = None
        with mock.patch.dict(
            os.environ, {"VIRUSTOTAL_API_KEY": f"{KEY1},{KEY2}"}
        ), mock.patch.object(
            virustotal_identity.utils, "cf_aware_get", side_effect=fake_get
        ):
            identities = virustotal_identity.identities_for_sha256(
                SHA, "com.example.app"
            )
        virustotal_identity._RING = None
        self.assertEqual(seen[:2], [KEY1, KEY2])
        self.assertEqual(len(identities), 1)


KEY3 = "9999aaaabbbbccccddddeeeeffff0000"


class SpareSecretEnvTests(unittest.TestCase):
    def test_spare_secrets_combine_with_primary_and_dedupe(self):
        env = {
            "VIRUSTOTAL_API_KEY": f"{KEY1},{KEY2}",
            "VIRUSTOTAL_API_KEY_2": KEY3,
            "VIRUSTOTAL_API_KEY_3": KEY2,
        }
        with mock.patch.dict(os.environ, env, clear=True):
            self.assertEqual(api_keys_from_env(), [KEY1, KEY2, KEY3])

    def test_spare_secret_alone_enables_keys(self):
        with mock.patch.dict(
            os.environ, {"VIRUSTOTAL_API_KEY_2": KEY2}, clear=True
        ):
            self.assertEqual(api_keys_from_env(), [KEY2])
            self.assertTrue(ApiKeyRing(api_keys_from_env()))
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(api_keys_from_env(), [])

    def test_workflow_passes_spare_secrets_everywhere(self):
        from pathlib import Path

        workflow = Path(".github/workflows/build.yml").read_text(
            encoding="utf-8"
        )
        primary = workflow.count(
            "VIRUSTOTAL_API_KEY: ${{ secrets.VIRUSTOTAL_API_KEY }}"
        )
        self.assertGreater(primary, 0)
        for suffix in ("_2", "_3"):
            self.assertEqual(
                workflow.count(
                    f"VIRUSTOTAL_API_KEY{suffix}: "
                    f"${{{{ secrets.VIRUSTOTAL_API_KEY{suffix} }}}}"
                ),
                primary,
            )


class RedactionTests(unittest.TestCase):
    def test_key_list_never_survives_redaction(self):
        for text in (
            f"VIRUSTOTAL_API_KEY={KEY1},{KEY2} done",
            f"x-apikey: {KEY1},{KEY2}",
            f"VIRUSTOTAL_API_KEY_2={KEY2}",
            f"VIRUSTOTAL_API_KEY_3: {KEY2}",
        ):
            redacted = redact_secrets(text)
            self.assertNotIn(KEY1, redacted)
            self.assertNotIn(KEY2, redacted)


if __name__ == "__main__":
    unittest.main()
