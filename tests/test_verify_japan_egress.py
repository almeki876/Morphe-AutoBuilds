import io
import unittest
from unittest import mock
from urllib.error import HTTPError

from scripts import verify_japan_egress


def _fake_response(body: str) -> mock.Mock:
    response = mock.Mock()
    response.read.return_value = body.encode()
    response.__enter__ = mock.Mock(return_value=response)
    response.__exit__ = mock.Mock(return_value=False)
    return response


_RESPONSES = {
    "https://www.cloudflare.com/cdn-cgi/trace": "fl=1\nloc=JP\n",
    "https://api.country.is/": '{"ip": "203.0.113.1", "country": "JP"}',
    "https://get.geojs.io/v1/ip/country.json": '{"country": "JP"}',
    "https://api.ip.sb/geoip": '{"country_code": "JP"}',
}


class VerifyJapanEgressTests(unittest.TestCase):
    def test_two_independent_jp_results_are_accepted(self) -> None:
        self.assertTrue(
            verify_japan_egress.is_verified_japan(
                {"cloudflare": "JP", "country.is": "JP"}
            )
        )

    def test_one_jp_result_is_not_enough(self) -> None:
        self.assertFalse(
            verify_japan_egress.is_verified_japan({"cloudflare": "JP"})
        )

    def test_conflicting_country_fails_closed(self) -> None:
        self.assertFalse(
            verify_japan_egress.is_verified_japan(
                {"cloudflare": "JP", "country.is": "US", "ipapi": "JP"}
            )
        )

    def test_probes_cover_four_independent_services(self) -> None:
        names = [name for name, _probe in verify_japan_egress.PROBES]
        self.assertEqual(names, ["cloudflare", "country.is", "geojs", "ip.sb"])

    def test_probe_countries_parses_each_service_format(self) -> None:
        def fake_request(url: str) -> str:
            return _RESPONSES[url]

        with mock.patch.object(verify_japan_egress, "_request", fake_request):
            results = verify_japan_egress.probe_countries()
        self.assertEqual(
            results,
            {"cloudflare": "JP", "country.is": "JP", "geojs": "JP", "ip.sb": "JP"},
        )
        self.assertTrue(verify_japan_egress.is_verified_japan(results))

    def test_japan_route_survives_two_dead_probes(self) -> None:
        # The 2026-12-10 failure mode: two probes permanently unusable
        # while the exit is genuinely in Japan. The remaining probes
        # must still be able to reach the two-confirmation threshold.
        def fake_request(url: str) -> str:
            if "cloudflare" in url or "geojs" in url:
                raise OSError("probe unavailable")
            return _RESPONSES[url]

        with mock.patch.object(verify_japan_egress, "_request", fake_request):
            results = verify_japan_egress.probe_countries()
        self.assertTrue(verify_japan_egress.is_verified_japan(results))

    def test_request_retries_transient_rate_limit(self) -> None:
        rate_limited = HTTPError(
            "https://example.test", 429, "Too Many Requests", {}, io.BytesIO(b"")
        )
        with (
            mock.patch.object(
                verify_japan_egress,
                "urlopen",
                side_effect=[rate_limited, _fake_response("JP")],
            ),
            mock.patch.object(verify_japan_egress.time, "sleep"),
        ):
            self.assertEqual(
                verify_japan_egress._request("https://example.test"), "JP"
            )

    def test_request_does_not_retry_permanent_errors(self) -> None:
        forbidden = HTTPError(
            "https://example.test", 403, "Forbidden", {}, io.BytesIO(b"")
        )
        with mock.patch.object(
            verify_japan_egress, "urlopen", side_effect=forbidden
        ) as urlopen:
            with self.assertRaises(HTTPError):
                verify_japan_egress._request("https://example.test")
        self.assertEqual(urlopen.call_count, 1)

    def test_main_retries_then_accepts_japan(self) -> None:
        with (
            mock.patch.object(
                verify_japan_egress,
                "probe_countries",
                side_effect=[
                    {"cloudflare": "US", "country.is": "US"},
                    {"cloudflare": "JP", "country.is": "JP"},
                ],
            ),
            mock.patch.object(verify_japan_egress.time, "sleep"),
        ):
            self.assertEqual(verify_japan_egress.main(), 0)

    def test_main_fails_without_japanese_egress(self) -> None:
        with (
            mock.patch.object(
                verify_japan_egress,
                "probe_countries",
                return_value={"cloudflare": "US", "country.is": "US"},
            ),
            mock.patch.object(verify_japan_egress.time, "sleep"),
        ):
            self.assertEqual(verify_japan_egress.main(), 1)


if __name__ == "__main__":
    unittest.main()
