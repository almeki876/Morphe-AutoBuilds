import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from src import aurora_play


class DispenserRegistrationTests(unittest.TestCase):
    def setUp(self) -> None:
        aurora_play._fast_gplaydl_registration_error = None

    def tearDown(self) -> None:
        aurora_play._fast_gplaydl_registration_error = None

    @mock.patch("src.aurora_play.shutil.which", return_value="/usr/bin/gplaydl")
    @mock.patch("src.aurora_play._run")
    def test_unregistered_account_raises_clear_configuration_error(
        self, run: mock.Mock, _which: mock.Mock
    ) -> None:
        run.return_value = mock.Mock(
            returncode=1,
            stdout=(
                'HTTP Request: POST https://dispenser.gplaydl.com/api/auth'
                '?email=x "HTTP/1.1 404 Not Found"\n'
                "that email is not one of your registered accounts"
            ),
        )
        with mock.patch.dict(
            os.environ, {"GPLAYDL_API_KEY": "secret-key"}, clear=False
        ):
            with tempfile.TemporaryDirectory() as directory:
                with self.assertRaises(
                    aurora_play.DispenserAccountNotRegisteredError
                ) as caught:
                    aurora_play._download_with_fast_gplaydl(
                        "com.example.app", None, Path(directory)
                    )
        message = str(caught.exception)
        self.assertIn("AURORA_DISPENSER_URL", message)
        self.assertIn("not registered", message)

    @mock.patch("src.aurora_play.shutil.which", return_value="/usr/bin/gplaydl")
    @mock.patch("src.aurora_play._run")
    def test_registration_refusal_is_not_repeated_for_every_app(
        self, run: mock.Mock, _which: mock.Mock
    ) -> None:
        run.return_value = mock.Mock(
            returncode=1,
            stdout="that email is not one of your registered accounts",
        )
        with mock.patch.dict(
            os.environ, {"GPLAYDL_API_KEY": "secret-key"}, clear=False
        ):
            with tempfile.TemporaryDirectory() as directory:
                for _ in range(2):
                    with self.assertRaises(
                        aurora_play.DispenserAccountNotRegisteredError
                    ):
                        aurora_play._download_with_fast_gplaydl(
                            "com.example.app", None, Path(directory)
                        )
        self.assertEqual(run.call_count, 1)

    @mock.patch("src.aurora_play.shutil.which", return_value="/usr/bin/gplaydl")
    @mock.patch("src.aurora_play._run")
    def test_other_failures_stay_generic_and_unmemoized(
        self, run: mock.Mock, _which: mock.Mock
    ) -> None:
        run.return_value = mock.Mock(returncode=1, stdout="connection reset")
        with mock.patch.dict(
            os.environ, {"GPLAYDL_API_KEY": "secret-key"}, clear=False
        ):
            with tempfile.TemporaryDirectory() as directory:
                for _ in range(2):
                    with self.assertRaisesRegex(RuntimeError, "exited non-zero"):
                        aurora_play._download_with_fast_gplaydl(
                            "com.example.app", None, Path(directory)
                        )
        self.assertEqual(run.call_count, 2)
        self.assertIsNone(aurora_play._fast_gplaydl_registration_error)


if __name__ == "__main__":
    unittest.main()
