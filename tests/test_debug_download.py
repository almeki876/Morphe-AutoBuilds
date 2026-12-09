import unittest
from unittest import mock

from scripts import debug_download
from src import providers
from src.utils import BotProtectionError
from src.versioning import VersionCandidate


class FakeClock:
    """Deterministic clock: every call advances by a fixed step."""

    def __init__(self, step: float = 0.5) -> None:
        self.now = 0.0
        self.step = step

    def __call__(self) -> float:
        self.now += self.step
        return self.now


def _module(**attrs):
    module = mock.Mock()
    for name in ("get_download_link_for_candidate", "get_download_link"):
        if name not in attrs:
            # getattr(module, name, None) must be None for absent resolvers;
            # a plain Mock would fabricate attributes.
            setattr(module, name, None)
    for key, value in attrs.items():
        setattr(module, key, value)
    return module


class ProbeAppTests(unittest.TestCase):
    def _run(self, *, modules, priority=("apkmirror",), configs=None,
             candidates=None, package="com.example.app"):
        configs = configs or {}
        resolved = (
            candidates
            if candidates is not None
            else [VersionCandidate(name="1.2.3", code="123")]
        )
        with (
            mock.patch.object(
                providers, "configured_package", return_value=package
            ),
            mock.patch.object(
                providers, "download_priority", return_value=priority
            ),
            mock.patch.object(
                providers,
                "load_config",
                side_effect=lambda app, platform: configs.get(platform, {
                    "package": package, "version": "", "name": app,
                }),
            ),
            mock.patch.object(
                providers, "resolve_patch_candidates",
                side_effect=lambda app, pkg, cands: list(cands),
            ),
            mock.patch.dict(providers.MODULES, modules, clear=False),
            # The probe is a read-only tool: its tests must never touch the
            # network. _find_tools downloads CLI/bundle files from GitHub
            # (and can hit API rate-limit backoff sleeps of ~30 minutes).
            mock.patch.object(
                debug_download.download_apks, "_find_tools",
                return_value=([], "cli.jar", "bundle.mpp"),
            ),
            mock.patch.object(
                debug_download.utils, "get_supported_version_candidates",
                return_value=resolved,
            ),
        ):
            return debug_download.probe_app(
                "example", source="morphe", clock=FakeClock()
            )

    def test_link_resolution_success_stops_chain(self) -> None:
        calls = []

        def link_for_candidate(candidate, app, config):
            calls.append(candidate)
            return "https://dl.example.com/app-1.2.3.apk"

        module = _module(get_download_link_for_candidate=link_for_candidate)
        with mock.patch.object(
            debug_download.download_apks, "_find_tools",
            return_value=([], "cli.jar", "bundle.mpp"),
        ), mock.patch.object(
            debug_download.utils, "get_supported_version_candidates",
            return_value=[VersionCandidate(name="1.2.3", code="123")],
        ):
            result = self._run(modules={"apkmirror": module})
        self.assertTrue(result.obtainable)
        self.assertEqual(result.chosen.name, "apkmirror")
        self.assertEqual(result.chosen.candidate.code, "123")
        self.assertEqual(len(calls), 1)
        # Phase step + provider step both recorded with fake-clock timings.
        self.assertEqual(result.steps[0].name, "patch-candidates+identity")
        self.assertGreater(result.steps[-1].seconds, 0)

    def test_alias_fallback_when_no_candidate_resolver(self) -> None:
        seen = []

        def get_download_link(alias, app, config):
            seen.append(alias)
            if alias == "1.2.3":
                return "https://dl.example.com/app.apk"
            raise ValueError("not hosted")

        module = _module(get_download_link=get_download_link)
        with mock.patch.object(
            debug_download.download_apks, "_find_tools",
            return_value=([], "cli.jar", "bundle.mpp"),
        ), mock.patch.object(
            debug_download.utils, "get_supported_version_candidates",
            return_value=[VersionCandidate(name="1.2.3", code="123")],
        ):
            result = self._run(modules={"apkmirror": module})
        self.assertTrue(result.obtainable)
        self.assertIn("1.2.3", seen)

    def test_failure_reasons_and_chain_continuation(self) -> None:
        def blocked(candidate, app, config):
            raise BotProtectionError("cloudflare")

        def no_link(candidate, app, config):
            raise ValueError("release not found")

        modules = {
            "apkmirror": _module(get_download_link_for_candidate=blocked),
            "apkpure": _module(get_download_link_for_candidate=no_link),
        }
        with mock.patch.object(
            debug_download.download_apks, "_find_tools",
            return_value=([], "cli.jar", "bundle.mpp"),
        ), mock.patch.object(
            debug_download.utils, "get_supported_version_candidates",
            return_value=[VersionCandidate(name="1.2.3", code="123")],
        ):
            result = self._run(
                modules=modules, priority=("apkmirror", "apkpure")
            )
        self.assertFalse(result.obtainable)
        by_name = {s.name: s for s in result.steps}
        self.assertEqual(by_name["apkmirror"].status, "no-link")
        self.assertIn("bot protection", by_name["apkmirror"].detail)
        self.assertIn("release not found", by_name["apkpure"].detail)

    def test_no_package_is_a_clean_failure(self) -> None:
        with mock.patch.object(
            providers, "configured_package", return_value=None
        ):
            result = debug_download.probe_app("ghost", clock=FakeClock())
        self.assertFalse(result.obtainable)
        self.assertEqual(result.steps[0].status, "failed")

    def test_direct_url_short_circuits_without_fetching(self) -> None:
        module = _module()
        configs = {
            "github": {
                "package": "com.example.app",
                "direct_url": "https://files.example.com/app.apk",
                "version": "9.9",
            }
        }
        result = self._run(
            modules={"github": module},
            priority=("github",),
            configs=configs,
            candidates=[],
        )
        self.assertTrue(result.obtainable)
        self.assertIn("direct_url", result.chosen.detail)

    def test_bytes_are_never_downloaded(self) -> None:
        module = _module(
            get_download_link_for_candidate=lambda c, a, cfg: (
                "https://dl.example.com/app.apk"
            )
        )
        with mock.patch.object(
            debug_download.download_apks, "_find_tools",
            return_value=([], "cli.jar", "bundle.mpp"),
        ), mock.patch.object(
            debug_download.utils, "get_supported_version_candidates",
            return_value=[VersionCandidate(name="1.2.3", code="123")],
        ), mock.patch(
            "src.downloader.download_resource",
            side_effect=AssertionError("byte fetch attempted"),
        ) as fetch:
            result = self._run(modules={"apkmirror": module})
        self.assertTrue(result.obtainable)
        fetch.assert_not_called()


class ReportAndCliTests(unittest.TestCase):
    def _fake_result(self, obtainable: bool) -> debug_download.AppResult:
        result = debug_download.AppResult(app="example", package="com.x")
        step = debug_download.StepResult(
            "apkmirror",
            "ok" if obtainable else "no-link",
            1.25,
            "detail",
            candidate=VersionCandidate(name="1.0", code="10")
            if obtainable
            else None,
        )
        result.steps.append(step)
        if obtainable:
            result.chosen = step
        return result

    def test_format_report_table(self) -> None:
        text = debug_download.format_report([self._fake_result(True)])
        self.assertIn("apkmirror", text)
        self.assertIn("1.25s", text)
        self.assertIn("=> obtainable: apkmirror 10 (1.0)", text)

    def test_main_exit_codes(self) -> None:
        with mock.patch.object(
            debug_download, "probe_app",
            return_value=self._fake_result(True),
        ):
            self.assertEqual(debug_download.main(["example"]), 0)
        with mock.patch.object(
            debug_download, "probe_app",
            return_value=self._fake_result(False),
        ):
            self.assertEqual(debug_download.main(["example"]), 1)


if __name__ == "__main__":
    unittest.main()


class ProbeIsolationTests(unittest.TestCase):
    def test_bundle_inspection_never_writes_into_repo(self) -> None:
        """get_supported_version_candidates may extract files into cwd
        (e.g. patches-list.json); the probe must run it in a scratch dir
        and leave the repository untouched."""
        import os
        import tempfile
        from pathlib import Path

        def write_marker(package, cli, bundle):
            Path("patches-list.json").write_text("extracted", encoding="utf-8")
            return []

        with tempfile.TemporaryDirectory() as repo:
            original = Path.cwd()
            os.chdir(repo)
            try:
                with (
                    mock.patch.object(
                        providers, "configured_package",
                        return_value="com.example.app",
                    ),
                    mock.patch.object(
                        providers, "download_priority", return_value=(),
                    ),
                    mock.patch.object(
                        debug_download.download_apks, "_find_tools",
                        return_value=([], Path("cli.jar"), Path("bundle.mpp")),
                    ),
                    mock.patch.object(
                        debug_download.utils, "get_supported_version_candidates",
                        side_effect=write_marker,
                    ),
                    mock.patch.object(
                        providers, "resolve_patch_candidates",
                        side_effect=lambda app, pkg, cands: list(cands),
                    ),
                ):
                    debug_download.probe_app(
                        "example", source="morphe", clock=FakeClock()
                    )
                self.assertFalse(Path(repo, "patches-list.json").exists())
                self.assertEqual(Path.cwd(), Path(repo))
            finally:
                os.chdir(original)
