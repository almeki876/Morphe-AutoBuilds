import unittest
from unittest import mock

from src import aptoide

_PACKAGE = "com.example.app"
_PATH = "https://pool.apk.aptoide.com/store/com-example-123.apk"
_FILE = {"vername": "8.7.1", "vercode": 87100, "path": _PATH}

# Live-verified (2026-12-08): getApp answers with the nodes.meta.data
# envelope, not the top-level ``data`` object the store_name code paths
# originally read. Both shapes must keep working.
_NODES_PAYLOAD = {"info": {"status": "OK"}, "nodes": {"meta": {"data": {"package": _PACKAGE, "file": _FILE}}}}
_LEGACY_PAYLOAD = {"info": {"status": "OK"}, "data": {"package": _PACKAGE, "file": _FILE}}


def _response(payload):
    response = mock.Mock(status_code=200)
    response.json.return_value = payload
    return response


class AptoideGetAppShapeTests(unittest.TestCase):
    _CONFIG = {"package": _PACKAGE, "store_name": "somestore"}

    def test_latest_version_from_nodes_envelope(self) -> None:
        with mock.patch(
            "src.aptoide.utils.cf_aware_get", return_value=_response(_NODES_PAYLOAD)
        ) as get:
            version = aptoide.get_latest_version("app", dict(self._CONFIG))
        self.assertEqual(version, "8.7.1")
        self.assertIn("getApp?", get.call_args.args[0])

    def test_latest_version_from_legacy_data_envelope(self) -> None:
        with mock.patch(
            "src.aptoide.utils.cf_aware_get", return_value=_response(_LEGACY_PAYLOAD)
        ):
            version = aptoide.get_latest_version("app", dict(self._CONFIG))
        self.assertEqual(version, "8.7.1")

    def test_latest_version_nodes_envelope_without_file_raises(self) -> None:
        payload = {"nodes": {"meta": {"data": {"package": _PACKAGE}}}}
        with mock.patch(
            "src.aptoide.utils.cf_aware_get", return_value=_response(payload)
        ):
            with self.assertRaises(ValueError):
                aptoide.get_latest_version("app", dict(self._CONFIG))

    def test_download_link_from_nodes_envelope(self) -> None:
        with mock.patch(
            "src.aptoide.utils.cf_aware_get", return_value=_response(_NODES_PAYLOAD)
        ):
            path = aptoide.get_download_link("8.7.1", "app", dict(self._CONFIG))
        self.assertEqual(path, _PATH)

    def test_download_link_from_legacy_data_envelope(self) -> None:
        with mock.patch(
            "src.aptoide.utils.cf_aware_get", return_value=_response(_LEGACY_PAYLOAD)
        ):
            path = aptoide.get_download_link("8.7.1", "app", dict(self._CONFIG))
        self.assertEqual(path, _PATH)


class AptoideSearchShapeTests(unittest.TestCase):
    """apps/search still answers with the datalist envelope (verified live);
    the untouched search parsing must keep working."""

    def test_latest_version_via_search_datalist(self) -> None:
        payload = {
            "info": {"status": "OK"},
            "datalist": {
                "list": [
                    {"package": "com.example.other", "file": {"vername": "1.0"}},
                    {"package": _PACKAGE, "file": {"vername": "87100 (8.7.1)"}},
                ]
            },
        }
        with mock.patch(
            "src.aptoide.utils.cf_aware_get", return_value=_response(payload)
        ):
            version = aptoide.get_latest_version("app", {"package": _PACKAGE})
        self.assertEqual(version, "8.7.1")


if __name__ == "__main__":
    unittest.main()
