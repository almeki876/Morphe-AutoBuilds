import io
import os
import stat
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from src import aurora_play
from src.apk_identity import ApkIdentity
from src.versioning import VersionCandidate


class AuroraPlayTests(unittest.TestCase):
    def test_package_apks_keeps_base_and_splits(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            base = root / "base.apk"
            split = root / "split_config.arm64_v8a.apk"
            base.write_bytes(b"base")
            split.write_bytes(b"split")

            result = aurora_play._package_apks(
                [base, split], "com.example.app", root
            )

            self.assertEqual(result.suffix, ".apks")
            with zipfile.ZipFile(result) as archive:
                self.assertEqual(
                    set(archive.namelist()),
                    {"base.apk", "split_config.arm64_v8a.apk"},
                )

    @mock.patch("src.aurora_play.shutil.which", return_value="/usr/bin/gplaydl")
    @mock.patch("src.aurora_play._run")
    def test_linked_gplaydl_invokes_upstream_cli_with_exact_version_code(
        self,
        run: mock.Mock,
        _which: mock.Mock,
    ) -> None:
        def fake_run(command, *, cwd=None, env=None):
            output = Path(command[command.index("-o") + 1])
            (output / "com.example.app-123-base.apk").write_bytes(b"base")
            (output / "com.example.app-123-config.arm64_v8a.apk").write_bytes(b"split")
            return mock.Mock(returncode=0, stdout="ok")

        run.side_effect = fake_run
        candidate = VersionCandidate(name="1.2.3", code="123")
        with mock.patch.dict(
            os.environ,
            {
                "GPLAYDL_API_KEY": "secret-key",
                "GPLAYDL_DISPENSER_URL": "",
            },
            clear=False,
        ):
            with tempfile.TemporaryDirectory() as directory:
                result = aurora_play.download_candidate(
                    "com.example.app", candidate, Path(directory)
                )
                self.assertEqual(result.suffix, ".apks")

        command = run.call_args.args[0]
        self.assertEqual(command[:3], [sys.executable, "-m", "src.gplaydl_profile_retry"])
        self.assertEqual(command[3:5], ["download", "com.example.app"])
        self.assertEqual(command[command.index("-v") + 1], "123")
        self.assertEqual(command[command.index("-a") + 1], "arm64")
        self.assertNotIn("--dispenser", command)
        self.assertNotIn("secret-key", command)

    def test_discord_gplaydl_command_uses_exact_code_and_arm64(self) -> None:
        # Discord's verified target identity (Venus bundle CLI +
        # APKPure XAPK manifest): 351.11 - Stable == versionCode 351011.
        # The Play request must carry it as -v (otherwise gplaydl fetches
        # the current release) and must request the arm64 profile (the
        # APKPure XAPK is armeabi-v7a only, which the ABI gate rejects).
        with mock.patch.dict(os.environ, {}, clear=True):
            command = aurora_play._linked_gplaydl_command(
                "/usr/bin/gplaydl",
                "com.discord",
                Path("/tmp/downloads"),
                "351011",
            )
        self.assertEqual(command[command.index("-v") + 1], "351011")
        self.assertEqual(command[command.index("-a") + 1], "arm64")
        suffix = aurora_play._gplaydl_target_suffix(
            VersionCandidate(name="351.11 - Stable", code="351011")
        )
        self.assertIn("exact-versionCode=351011", suffix)

    def test_custom_dispenser_is_forwarded_to_upstream_cli(self) -> None:
        with mock.patch.dict(
            os.environ,
            {"GPLAYDL_DISPENSER_URL": "https://play.example.invalid"},
            clear=False,
        ):
            command = aurora_play._linked_gplaydl_command(
                "/usr/bin/gplaydl",
                "com.example.app",
                Path("downloads"),
                None,
            )

        self.assertEqual(
            command[command.index("--dispenser") + 1],
            "https://play.example.invalid",
        )

    @mock.patch("src.aurora_play._download_with_linked_gplaydl")
    @mock.patch("src.aurora_play._download_with_apkeep_google_play")
    @mock.patch("src.aurora_play._download_with_playfetch_google_play")
    @mock.patch("src.aurora_play._download_with_fast_gplaydl")
    def test_all_linked_failures_are_reported_without_anonymous_download(
        self,
        fast: mock.Mock,
        playfetch: mock.Mock,
        apkeep: mock.Mock,
        linked: mock.Mock,
    ) -> None:
        fast.side_effect = RuntimeError("fast linked service unavailable")
        playfetch.side_effect = RuntimeError("playfetch unavailable")
        apkeep.side_effect = RuntimeError("apkeep unavailable")
        linked.side_effect = RuntimeError("fresh linked service unavailable")
        candidate = VersionCandidate(name="1.2.3", code="123")

        with mock.patch.dict(os.environ, {"GPLAYDL_API_KEY": "secret-key"}, clear=False):
            with self.assertRaisesRegex(RuntimeError, "all Google Play download paths failed"):
                aurora_play.download_candidate("com.example.app", candidate, Path("."))

        fast.assert_called_once_with("com.example.app", candidate, Path("."), arch=None)
        linked.assert_called_once_with("com.example.app", candidate, Path("."), arch=None)

    def test_missing_api_key_refuses_fast_gplaydl(self) -> None:
        candidate = VersionCandidate(name="1.2.3", code="123")
        with mock.patch.dict(os.environ, {"GPLAYDL_API_KEY": ""}, clear=False):
            with self.assertRaisesRegex(RuntimeError, "anonymous Google Play downloads are disabled"):
                aurora_play._download_with_fast_gplaydl(
                    "com.example.app", candidate, Path(".")
                )

    @mock.patch("src.aurora_play.shutil.which", return_value="/usr/bin/gplaydl")
    @mock.patch("src.aurora_play._run")
    def test_download_candidate_passes_exact_version_code_and_keeps_splits(
        self,
        run: mock.Mock,
        _which: mock.Mock,
    ) -> None:
        def fake_run(command, *, cwd=None, env=None):
            output = Path(command[command.index("-o") + 1])
            (output / "base.apk").write_bytes(b"base")
            (output / "split_config.arm64_v8a.apk").write_bytes(b"split")
            return mock.Mock(returncode=0, stdout="ok")

        run.side_effect = fake_run
        candidate = VersionCandidate(name="9.8.7", code="987654")
        with mock.patch.dict(os.environ, {"GPLAYDL_API_KEY": "secret-key"}, clear=False):
            with tempfile.TemporaryDirectory() as directory:
                result = aurora_play.download_candidate(
                    "com.example.app",
                    candidate,
                    Path(directory),
                )
                self.assertTrue(result.is_file())
                with zipfile.ZipFile(result) as archive:
                    self.assertIn("base.apk", archive.namelist())
                    self.assertIn("split_config.arm64_v8a.apk", archive.namelist())

        command = run.call_args.args[0]
        self.assertEqual(command[command.index("download") + 1], "com.example.app")
        self.assertEqual(command[command.index("-v") + 1], "987654")
        self.assertIn("-o", command)

    @mock.patch("src.aurora_play.shutil.which", return_value="/usr/bin/gplaydl")
    @mock.patch("src.aurora_play._run")
    def test_current_play_download_does_not_guess_version_code(
        self,
        run: mock.Mock,
        _which: mock.Mock,
    ) -> None:
        def fake_run(command, *, cwd=None, env=None):
            output = Path(command[command.index("-o") + 1])
            (output / "base.apk").write_bytes(b"base")
            return mock.Mock(returncode=0, stdout="ok")

        run.side_effect = fake_run
        with mock.patch.dict(os.environ, {"GPLAYDL_API_KEY": "secret-key"}, clear=False):
            with tempfile.TemporaryDirectory() as directory:
                result = aurora_play._download_with_fast_gplaydl(
                    "com.example.app",
                    None,
                    Path(directory),
                )
                self.assertEqual(result.read_bytes(), b"base")

        command = run.call_args.args[0]
        self.assertNotIn("-v", command)
        self.assertEqual(command[command.index("download") + 1], "com.example.app")

    @mock.patch("src.aurora_play._download_with_fast_gplaydl")
    def test_adguard_never_touches_google_play(self, fast: mock.Mock) -> None:
        with self.assertRaises(aurora_play.GooglePlayDisabled):
            aurora_play.download_current("com.adguard.android", Path("."))
        fast.assert_not_called()

    @mock.patch("src.aurora_play.apk_identity.validate_identity")
    @mock.patch("src.aurora_play.shutil.which", return_value="/usr/bin/apkeep")
    @mock.patch("src.aurora_play._run")
    def test_apkeep_fallback_uses_google_play_ini_without_accepting_tos(
        self,
        run: mock.Mock,
        _which: mock.Mock,
        validate_identity: mock.Mock,
    ) -> None:
        observed: dict[str, object] = {}

        def fake_run(command, *, cwd=None, env=None):
            if command == ["/usr/bin/apkeep", "--version"]:
                return mock.Mock(returncode=0, stdout="apkeep 1.1.0\n")
            config = Path(command[command.index("-i") + 1])
            observed["command"] = list(command)
            observed["env"] = dict(env)
            observed["config"] = config.read_text(encoding="utf-8")
            observed["mode"] = stat.S_IMODE(config.stat().st_mode)
            output = Path(command[-1]) / "split-output"
            output.mkdir()
            (output / "base.apk").write_bytes(b"official-google-play-apk")
            return mock.Mock(returncode=0, stdout="downloaded successfully")

        run.side_effect = fake_run
        validate_identity.return_value = ApkIdentity(
            "jp.example.bank",
            "1.2.3",
            "40",
        )
        with (
            mock.patch.dict(
                os.environ,
                {
                    "GPLAY_EMAIL": "secret@example.com",
                    "GPLAY_AAS_TOKEN": "aas_et/secret-token",
                    "GPLAYDL_API_KEY": "secret-api-key",
                },
                clear=False,
            ),
            tempfile.TemporaryDirectory() as directory,
        ):
            result = aurora_play._download_with_apkeep_google_play(
                "jp.example.bank",
                Path(directory),
            )
            self.assertEqual(result.read_bytes(), b"official-google-play-apk")

        command = observed["command"]
        self.assertEqual(command[command.index("-d") + 1], "google-play")
        self.assertEqual(
            command[command.index("-o") + 1],
            "device=px_9a,locale=ja_JP,timezone=Asia/Tokyo,split_apk=true",
        )
        self.assertNotIn("--accept-tos", command)
        rendered_command = " ".join(command)
        self.assertNotIn("secret@example.com", rendered_command)
        self.assertNotIn("aas_et/secret-token", rendered_command)
        self.assertEqual(
            observed["config"],
            "[google]\nemail = secret@example.com\naas_token = aas_et/secret-token\n",
        )
        if os.name != "nt":
            self.assertEqual(observed["mode"], 0o600)
        self.assertNotIn("GPLAY_EMAIL", observed["env"])
        self.assertNotIn("GPLAY_AAS_TOKEN", observed["env"])
        self.assertNotIn("GPLAYDL_API_KEY", observed["env"])
        validate_identity.assert_called_once_with(
            result, "jp.example.bank", None, require_signer=True
        )

    @mock.patch("src.aurora_play.apk_identity.validate_identity")
    @mock.patch("src.aurora_play.shutil.which", return_value="/usr/bin/apkeep")
    @mock.patch("src.aurora_play._run")
    def test_apkeep_zero_exit_without_apk_is_failure(
        self,
        run: mock.Mock,
        _which: mock.Mock,
        validate_identity: mock.Mock,
    ) -> None:
        run.side_effect = [
            mock.Mock(returncode=0, stdout="apkeep 1.1.0\n"),
            mock.Mock(returncode=0, stdout="Invalid app response. Skipping..."),
        ]
        with (
            mock.patch.dict(
                os.environ,
                {
                    "GPLAY_EMAIL": "secret@example.com",
                    "GPLAY_AAS_TOKEN": "aas_et/secret-token",
                },
                clear=False,
            ),
            tempfile.TemporaryDirectory() as directory,
        ):
            with self.assertRaisesRegex(RuntimeError, "no usable APKs"):
                aurora_play._download_with_apkeep_google_play(
                    "jp.example.bank",
                    Path(directory),
                )
        validate_identity.assert_not_called()

    @mock.patch("src.aurora_play._download_with_linked_gplaydl")
    @mock.patch("src.aurora_play._download_with_apkeep_google_play")
    @mock.patch("src.aurora_play._download_with_playfetch_google_play")
    @mock.patch("src.aurora_play._download_with_fast_gplaydl")
    def test_current_release_prefers_fast_gplaydl(
        self,
        fast: mock.Mock,
        playfetch: mock.Mock,
        apkeep: mock.Mock,
        linked: mock.Mock,
    ) -> None:
        with tempfile.TemporaryDirectory() as directory:
            expected = Path(directory) / "gplaydl.apk"
            expected.write_bytes(b"official")
            fast.return_value = expected
            result = aurora_play.download_current(
                "jp.example.bank",
                Path(directory),
            )

        self.assertIs(result, expected)
        fast.assert_called_once_with("jp.example.bank", None, Path(directory), arch=None)
        playfetch.assert_not_called()
        apkeep.assert_not_called()
        linked.assert_not_called()

    @mock.patch("src.aurora_play._download_with_linked_gplaydl")
    @mock.patch("src.aurora_play._download_with_apkeep_google_play")
    @mock.patch("src.aurora_play._download_with_playfetch_google_play")
    @mock.patch("src.aurora_play._download_with_fast_gplaydl")
    def test_current_release_threads_per_app_arch(
        self,
        fast: mock.Mock,
        playfetch: mock.Mock,
        apkeep: mock.Mock,
        linked: mock.Mock,
    ) -> None:
        # AO2-X-05: download_current must forward the per-app arch so
        # v7a/TV apps do not fetch the arm64 build on the fast path.
        # HQ-H-02: the caller passes an Android ABI name; the value
        # forwarded past the aurora boundary must be converted to
        # gplaydl's vocabulary ("armeabi-v7a" -> "armv7") -- asserting
        # the raw ABI here previously ratified the bug.
        with tempfile.TemporaryDirectory() as directory:
            expected = Path(directory) / "gplaydl.apk"
            expected.write_bytes(b"official")
            fast.return_value = expected
            result = aurora_play.download_current(
                "jp.example.bank",
                Path(directory),
                arch="armeabi-v7a",
            )

        self.assertIs(result, expected)
        fast.assert_called_once_with(
            "jp.example.bank", None, Path(directory), arch="armv7"
        )

    def test_gplaydl_arch_conversion_covers_abi_vocabulary(self) -> None:
        cases = {
            "arm64-v8a": "arm64",
            "armeabi-v7a": "armv7",
            "armeabi": "armv7",
            "x86": "x86",
            "x86_64": "x86_64",
            "arm64": "arm64",
            "tv": "tv",
        }
        for abi, expected_arch in cases.items():
            with self.subTest(abi=abi):
                self.assertEqual(aurora_play._gplaydl_arch(abi), expected_arch)

    def test_linked_gplaydl_command_converts_abi_arch(self) -> None:
        with mock.patch.dict(
            os.environ,
            {"GPLAYDL_DISPENSER_URL": "", "GPLAYDL_EMAIL": "", "GPLAY_EMAIL": ""},
            clear=False,
        ):
            command = aurora_play._linked_gplaydl_command(
                "gplaydl", "jp.example.bank", Path("/tmp/dl"), None,
                arch="arm64-v8a",
            )
        self.assertEqual(command[command.index("-a") + 1], "arm64")

    @mock.patch("src.aurora_play._download_with_linked_gplaydl")
    @mock.patch("src.aurora_play._download_with_apkeep_google_play")
    @mock.patch("src.aurora_play._download_with_playfetch_google_play")
    @mock.patch("src.aurora_play._download_with_fast_gplaydl")
    def test_current_release_fast_failure_uses_playfetch(
        self,
        fast: mock.Mock,
        playfetch: mock.Mock,
        apkeep: mock.Mock,
        linked: mock.Mock,
    ) -> None:
        fast.side_effect = RuntimeError("temporary gplaydl failure")
        with tempfile.TemporaryDirectory() as directory:
            expected = Path(directory) / "playfetch.apk"
            expected.write_bytes(b"official")
            playfetch.return_value = expected
            result = aurora_play.download_current(
                "jp.example.bank",
                Path(directory),
            )

        self.assertIs(result, expected)
        playfetch.assert_called_once_with("jp.example.bank", Path(directory))
        apkeep.assert_not_called()
        linked.assert_not_called()

    @mock.patch("src.aurora_play._download_with_linked_gplaydl")
    @mock.patch("src.aurora_play._download_with_apkeep_google_play")
    @mock.patch("src.aurora_play._download_with_playfetch_google_play")
    @mock.patch("src.aurora_play._download_with_fast_gplaydl")
    def test_current_release_three_fast_paths_fail_uses_fresh_profile_gplaydl(
        self,
        fast: mock.Mock,
        playfetch: mock.Mock,
        apkeep: mock.Mock,
        linked: mock.Mock,
    ) -> None:
        fast.side_effect = RuntimeError("gplaydl unavailable")
        playfetch.side_effect = RuntimeError("playfetch unavailable")
        apkeep.side_effect = RuntimeError("apkeep unavailable")
        with tempfile.TemporaryDirectory() as directory:
            expected = Path(directory) / "fallback.apk"
            expected.write_bytes(b"official")
            linked.return_value = expected
            result = aurora_play.download_current(
                "jp.example.bank",
                Path(directory),
            )

        self.assertIs(result, expected)
        linked.assert_called_once_with("jp.example.bank", None, Path(directory), arch=None)

    @mock.patch("src.aurora_play.shutil.which", return_value="/usr/bin/gplaydl")
    @mock.patch("src.aurora_play._run")
    def test_fast_gplaydl_rejects_zero_exit_without_complete_apk_output(
        self,
        run: mock.Mock,
        _which: mock.Mock,
    ) -> None:
        run.return_value = mock.Mock(returncode=0, stdout="connection closed early")
        with mock.patch.dict(os.environ, {"GPLAYDL_API_KEY": "secret-key"}, clear=False):
            with tempfile.TemporaryDirectory() as directory:
                with self.assertRaisesRegex(IOError, "produced no APK files"):
                    aurora_play._download_with_fast_gplaydl(
                        "jp.example.bank", None, Path(directory)
                    )


    @mock.patch("src.aurora_play.google_play_metadata.current_release_identity_detailed", return_value=None)
    @mock.patch(
        "src.aurora_play.play_version_resolver.resolve_candidate",
        side_effect=aurora_play.play_version_resolver.VersionCodeResolutionError(
            "no provider could resolve a versionCode"
        ),
    )
    @mock.patch("src.aurora_play.apk_identity.validate_identity")
    @mock.patch("src.aurora_play._download_with_playfetch_google_play")
    @mock.patch("src.aurora_play._download_with_fast_gplaydl")
    def test_unresolved_version_code_probes_current_release_and_validates_identity(
        self,
        fast: mock.Mock,
        playfetch: mock.Mock,
        validate: mock.Mock,
        resolve_candidate: mock.Mock,
        current_identity: mock.Mock,
    ) -> None:
        fast.side_effect = RuntimeError("fast gplaydl failed")
        with tempfile.TemporaryDirectory() as directory:
            expected = Path(directory) / "downloaded.apk"
            expected.write_bytes(b"apk")
            playfetch.return_value = expected
            validate.return_value = ApkIdentity("com.anthropic.claude", "1.261023.20", "26102320")

            candidate = VersionCandidate(name="1.261023.20", raw="1.261023.20 (1 patch)")
            result = aurora_play.download_candidate(
                "com.anthropic.claude",
                candidate,
                Path(directory),
            )

        self.assertIs(result, expected)
        validate.assert_called_once_with(
            expected,
            "com.anthropic.claude",
            candidate,
            strict_version=True,
            require_signer=True,
        )


class GplaydlTargetLoggingTests(unittest.TestCase):
    """gplaydl start logs must state whether an exact version was requested.

    Regression coverage for the failure mode where a candidate without a
    versionCode silently degraded to a current-release download and the log
    gave no hint that Google Play was never asked for the exact version.
    """

    def _fake_run(self, command, *, cwd=None, env=None):
        output = Path(command[command.index("-o") + 1])
        (output / "base.apk").write_bytes(b"base")
        return mock.Mock(returncode=0, stdout="ok")

    @mock.patch("src.aurora_play.shutil.which", return_value="/usr/bin/gplaydl")
    @mock.patch("src.aurora_play._run")
    def test_fast_gplaydl_logs_exact_version_code(
        self, run: mock.Mock, _which: mock.Mock
    ) -> None:
        run.side_effect = self._fake_run
        candidate = VersionCandidate(name="1.2.3", code="123")
        with mock.patch.dict(
            os.environ, {"GPLAYDL_API_KEY": "secret-key"}, clear=False
        ):
            with tempfile.TemporaryDirectory() as directory:
                with self.assertLogs(level="INFO") as logs:
                    aurora_play._download_with_fast_gplaydl(
                        "com.example.app", candidate, Path(directory)
                    )
        self.assertTrue(
            any("exact-versionCode=123 (1.2.3)" in line for line in logs.output),
            logs.output,
        )
        command = run.call_args.args[0]
        self.assertEqual(command[command.index("-v") + 1], "123")

    @mock.patch("src.aurora_play.shutil.which", return_value="/usr/bin/gplaydl")
    @mock.patch("src.aurora_play._run")
    def test_fast_gplaydl_logs_why_candidate_without_code_is_current_only(
        self, run: mock.Mock, _which: mock.Mock
    ) -> None:
        run.side_effect = self._fake_run
        candidate = VersionCandidate(name="26.1.2.0")
        with mock.patch.dict(
            os.environ, {"GPLAYDL_API_KEY": "secret-key"}, clear=False
        ):
            with tempfile.TemporaryDirectory() as directory:
                with self.assertLogs(level="INFO") as logs:
                    aurora_play._download_with_fast_gplaydl(
                        "com.viber.voip", candidate, Path(directory)
                    )
        self.assertTrue(
            any(
                "candidate 26.1.2.0 has no versionCode" in line
                and "cannot be asked for this exact version" in line
                for line in logs.output
            ),
            logs.output,
        )
        command = run.call_args.args[0]
        self.assertNotIn("-v", command)

    @mock.patch("src.aurora_play.local_gplaydl_dispenser.ensure_running")
    @mock.patch("src.aurora_play.shutil.which", return_value="/usr/bin/gplaydl")
    @mock.patch("src.aurora_play._run")
    def test_linked_gplaydl_logs_why_candidate_without_code_is_current_only(
        self, run: mock.Mock, _which: mock.Mock, _ensure: mock.Mock
    ) -> None:
        run.side_effect = self._fake_run
        candidate = VersionCandidate(name="26.1.2.0")
        with mock.patch.dict(
            os.environ, {"GPLAYDL_API_KEY": "secret-key"}, clear=False
        ):
            with tempfile.TemporaryDirectory() as directory:
                with self.assertLogs(level="INFO") as logs:
                    aurora_play._download_with_linked_gplaydl(
                        "com.viber.voip", candidate, Path(directory)
                    )
        self.assertTrue(
            any(
                "fresh local JP device profile" in line
                and "candidate 26.1.2.0 has no versionCode" in line
                for line in logs.output
            ),
            logs.output,
        )
        command = run.call_args.args[0]
        self.assertNotIn("-v", command)

    @mock.patch("src.aurora_play.shutil.which", return_value="/usr/bin/gplaydl")
    @mock.patch("src.aurora_play._run")
    def test_fast_gplaydl_without_candidate_logs_no_exact_version(
        self, run: mock.Mock, _which: mock.Mock
    ) -> None:
        run.side_effect = self._fake_run
        with mock.patch.dict(
            os.environ, {"GPLAYDL_API_KEY": "secret-key"}, clear=False
        ):
            with tempfile.TemporaryDirectory() as directory:
                with self.assertLogs(level="INFO") as logs:
                    aurora_play._download_with_fast_gplaydl(
                        "com.example.app", None, Path(directory)
                    )
        self.assertTrue(
            any("no version candidate" in line for line in logs.output),
            logs.output,
        )
        self.assertFalse(
            any("exact-versionCode" in line for line in logs.output),
            logs.output,
        )

    @mock.patch("src.aurora_play._validate_current_fallback")
    @mock.patch("src.aurora_play._download_with_fast_gplaydl")
    @mock.patch("src.play_version_resolver.resolve_candidate")
    def test_download_candidate_warns_when_candidate_carries_no_code(
        self,
        resolve: mock.Mock,
        fast: mock.Mock,
        validate: mock.Mock,
    ) -> None:
        candidate = VersionCandidate(name="26.1.2.0")
        resolve.return_value = candidate
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            downloaded = root / "current.apk"
            downloaded.write_bytes(b"base")
            fast.return_value = downloaded
            validate.return_value = downloaded
            with self.assertLogs(level="WARNING") as logs:
                result = aurora_play.download_candidate(
                    "com.viber.voip", candidate, root
                )
        self.assertIs(result, downloaded)
        self.assertTrue(
            any(
                "No versionCode available for com.viber.voip candidate 26.1.2.0"
                in line
                and "candidate itself carries no versionCode" in line
                and "cannot be asked for this exact version" in line
                for line in logs.output
            ),
            logs.output,
        )

    @mock.patch("src.aurora_play._validate_current_fallback")
    @mock.patch("src.aurora_play._download_with_fast_gplaydl")
    @mock.patch("src.play_version_resolver.resolve_candidate")
    def test_download_candidate_does_not_warn_when_code_resolved(
        self,
        resolve: mock.Mock,
        fast: mock.Mock,
        validate: mock.Mock,
    ) -> None:
        candidate = VersionCandidate(name="1.2.3", code="123")
        resolve.return_value = candidate
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            downloaded = root / "exact.apk"
            downloaded.write_bytes(b"base")
            fast.return_value = downloaded
            with mock.patch.object(
                aurora_play.logging, "warning"
            ) as warning:
                result = aurora_play.download_candidate(
                    "com.example.app", candidate, root
                )
        self.assertIs(result, downloaded)
        validate.assert_not_called()
        self.assertFalse(
            any(
                "No versionCode available" in str(call)
                for call in warning.call_args_list
            ),
            warning.call_args_list,
        )


def _packaged_contents(result: Path) -> dict[str, bytes]:
    """Name -> bytes for a packaged result (.apk copy or .apks zip)."""
    if result.suffix == ".apks":
        with zipfile.ZipFile(result) as archive:
            return {
                name: archive.read(name) for name in archive.namelist()
            }
    return {result.name: result.read_bytes()}


def _large_body(marker: bytes, size: int) -> bytes:
    return (marker * (size // len(marker) + 1))[:size]


class AuroraRealisticPayloadTests(unittest.TestCase):
    """C6: realistic gplaydl payloads and the collection edge cases
    the 4-byte payloads never modelled."""

    @mock.patch("src.aurora_play.shutil.which", return_value="/usr/bin/gplaydl")
    @mock.patch("src.aurora_play._run")
    def test_fast_gplaydl_packages_base_and_several_large_splits(
        self, run: mock.Mock, _which: mock.Mock
    ) -> None:
        payloads = {
            "com.example.app-123-base.apk": _large_body(b"BASE", 300_000),
            "com.example.app-123-config.arm64_v8a.apk": _large_body(
                b"ARM64", 200_000
            ),
            "com.example.app-123-config.en.apk": _large_body(
                b"ENGLISH", 50_000
            ),
            "com.example.app-123-config.xxhdpi.apk": _large_body(
                b"DENSITY", 80_000
            ),
        }

        def fake_run(command, *, cwd=None, env=None):
            output = Path(command[command.index("-o") + 1])
            for name, body in payloads.items():
                (output / name).write_bytes(body)
            return mock.Mock(returncode=0, stdout="ok")

        run.side_effect = fake_run
        candidate = VersionCandidate(name="1.2.3", code="123")
        with mock.patch.dict(
            os.environ, {"GPLAYDL_API_KEY": "secret-key"}, clear=False
        ):
            with tempfile.TemporaryDirectory() as directory:
                result = aurora_play._download_with_fast_gplaydl(
                    "com.example.app", candidate, Path(directory)
                )
                contents = _packaged_contents(result)

        self.assertEqual(contents, payloads)

    def test_stale_apk_from_prior_attempt_must_not_be_packaged(self) -> None:
        # HANDOFF (C6): _collect_linked_download rglobs every *.apk in
        # the downloads tree, so an APK left over from a prior attempt
        # in a reused downloads directory is swept into this
        # download's package. Correct contract: only the files this
        # attempt's tool produced may be packaged.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            downloads = root / "downloads"
            downloads.mkdir()
            output = root / "output"
            output.mkdir()
            stale = downloads / "stale-from-prior-attempt.apk"
            stale.write_bytes(_large_body(b"STALE", 10_000))
            fresh = downloads / "base.apk"
            fresh_body = _large_body(b"FRESH", 20_000)
            fresh.write_bytes(fresh_body)

            result = aurora_play._collect_linked_download(
                downloads,
                "com.example.app",
                output,
                mock.Mock(returncode=0, stdout="ok"),
            )
            contents = _packaged_contents(result)

        self.assertEqual(contents, {"com.example.app-google-play.apk": fresh_body})

    def test_package_named_payloads_are_collected(self) -> None:
        # gplaydl names some payloads after the package
        # (<package>-<code>.apk base, -chrome.apk feature module);
        # dropping them packaged a base-less split set.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            downloads = root / "downloads"
            downloads.mkdir()
            output = root / "output"
            output.mkdir()
            base_body = _large_body(b"BASE", 10_000)
            chrome_body = _large_body(b"CHROME", 11_000)
            (downloads / "com.example.app-123.apk").write_bytes(base_body)
            (downloads / "com.example.app-123-chrome.apk").write_bytes(
                chrome_body
            )
            (downloads / "stale-from-prior-attempt.apk").write_bytes(
                _large_body(b"STALE", 10_000)
            )
            result = aurora_play._collect_linked_download(
                downloads,
                "com.example.app",
                output,
                mock.Mock(returncode=0, stdout="ok"),
            )
            contents = _packaged_contents(result)
        self.assertEqual(
            set(contents.values()), {base_body, chrome_body}
        )

    def test_duplicate_split_basenames_across_dirs_are_both_packaged(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            downloads = root / "downloads"
            (downloads / "bundle-a").mkdir(parents=True)
            (downloads / "bundle-b").mkdir(parents=True)
            output = root / "output"
            output.mkdir()
            base_body = _large_body(b"BASE", 10_000)
            split_a = _large_body(b"SPLIT-A", 11_000)
            split_b = _large_body(b"SPLIT-B", 12_000)
            (downloads / "base.apk").write_bytes(base_body)
            (downloads / "bundle-a" / "split_config.en.apk").write_bytes(
                split_a
            )
            (downloads / "bundle-b" / "split_config.en.apk").write_bytes(
                split_b
            )

            result = aurora_play._collect_linked_download(
                downloads,
                "com.example.app",
                output,
                mock.Mock(returncode=0, stdout="ok"),
            )
            contents = _packaged_contents(result)

        # No payload is lost or overwritten despite the shared
        # basename: the duplicate is packaged under a distinct name.
        self.assertEqual(len(contents), 3)
        self.assertEqual(
            set(contents.values()), {base_body, split_a, split_b}
        )
        self.assertIn("split_config.en.apk", contents)

    @mock.patch("src.aurora_play.shutil.which", return_value="/usr/bin/gplaydl")
    @mock.patch("src.aurora_play._run")
    def test_tool_exit_zero_after_truncated_write_must_be_detected(
        self, run: mock.Mock, _which: mock.Mock
    ) -> None:
        # HANDOFF (C6): the tool exits 0 after writing only a prefix
        # of the APK. Collection checks only size > 0, so the
        # truncated (not even a readable zip) payload is packaged and
        # returned as a successful download on the exact-versionCode
        # fast path, which performs no identity validation.
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr(
                "AndroidManifest.xml", _large_body(b"MANIFEST", 100_000)
            )
            archive.writestr("classes.dex", _large_body(b"DEX", 100_000))
        intact = buffer.getvalue()
        truncated = intact[: len(intact) // 3]

        def fake_run(command, *, cwd=None, env=None):
            output = Path(command[command.index("-o") + 1])
            (output / "base.apk").write_bytes(truncated)
            return mock.Mock(returncode=0, stdout="ok")

        run.side_effect = fake_run
        candidate = VersionCandidate(name="1.2.3", code="123")
        with mock.patch.dict(
            os.environ, {"GPLAYDL_API_KEY": "secret-key"}, clear=False
        ):
            with tempfile.TemporaryDirectory() as directory:
                with self.assertRaises((IOError, RuntimeError, ValueError)):
                    aurora_play._download_with_fast_gplaydl(
                        "com.example.app", candidate, Path(directory)
                    )


if __name__ == "__main__":
    unittest.main()
