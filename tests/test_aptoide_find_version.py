"""Pin the listAppVersions envelope used by ``aptoide._find_version``.

Live-verified 2026-12-08: the current response is a top-level ``list``
whose items carry ``file.vername`` / ``file.vercode`` / ``file.path``;
the retired envelope nested the same items under ``datalist.list``.
The download path previously read only ``datalist`` and silently missed
every release, and no fixture pinned the envelope at all.
"""

import unittest
from unittest.mock import patch

from src import aptoide


class _Response:
    """Plain response double (``cf_aware_get`` results are not context managers)."""

    def __init__(self, payload):
        self._payload = payload

    def raise_for_status(self):
        return None

    def json(self):
        return self._payload


def _item(name, code, path="https://pool.aptoide.com/example/app.apk"):
    return {"file": {"vername": name, "vercode": code, "path": path}}


class AptoideFindVersionTests(unittest.TestCase):
    def test_current_top_level_list_envelope_resolves(self):
        payload = {"info": {"status": "OK"}, "list": [_item("2.26.49.1", 264900110)]}
        with patch.object(aptoide.utils, "cf_aware_get", return_value=_Response(payload)):
            code, path = aptoide._find_version("com.whatsapp", "2.26.49.1", "")
        self.assertEqual(code, "264900110")
        self.assertIsNotNone(path)

    def test_legacy_datalist_envelope_still_resolves(self):
        payload = {"datalist": {"list": [_item("2.26.49.1", 264900110)]}}
        with patch.object(aptoide.utils, "cf_aware_get", return_value=_Response(payload)):
            code, _ = aptoide._find_version("com.whatsapp", "2.26.49.1", "")
        self.assertEqual(code, "264900110")

    def test_unknown_envelope_warns_instead_of_silent_miss(self):
        payload = {"results": [_item("2.26.49.1", 264900110)]}
        with patch.object(aptoide.utils, "cf_aware_get", return_value=_Response(payload)):
            with self.assertLogs(level="WARNING") as logs:
                code, path = aptoide._find_version("com.whatsapp", "2.26.49.1", "")
        self.assertEqual((code, path), (None, None))
        self.assertTrue(any("unrecognized listAppVersions envelope" in line for line in logs.output))

    def test_known_empty_envelope_does_not_warn(self):
        payload = {"info": {"status": "OK"}, "list": []}
        with patch.object(aptoide.utils, "cf_aware_get", return_value=_Response(payload)):
            with self.assertNoLogs(level="WARNING"):
                code, path = aptoide._find_version("com.whatsapp", "9.9.9", "")
        self.assertEqual((code, path), (None, None))


if __name__ == "__main__":
    unittest.main()
