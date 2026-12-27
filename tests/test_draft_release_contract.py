"""Contract tests for draft_release's real `gh` interface (AO-X-12)
and for the both-forms asset-name collision guard.

``cleanup_stale_drafts`` DELETES releases based solely on
``list_releases()`` output, yet every pre-existing cleanup test mocked
that function itself — a `gh release list` field-name or JSON-shape
mistake was invisible to the suite.  These tests pin the contract
against recorded, realistically shaped `gh` output, and cover the
malformed / naive ``createdAt`` branches of the age guard.
"""

from __future__ import annotations

import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from scripts import draft_release

# Recorded shape of `gh release list --json
# tagName,isDraft,name,createdAt` output (gh emits RFC 3339 UTC
# timestamps and exactly these field names).
GH_RELEASE_LIST_JSON = json.dumps(
    [
        {
            "createdAt": "2026-12-05T03:17:00Z",
            "isDraft": True,
            "name": "2026.12.05.1217",
            "tagName": "2026.12.05.1217",
        },
        {
            "createdAt": "2026-12-07T06:36:41Z",
            "isDraft": True,
            "name": "Automated base APK cache",
            "tagName": "untagged-223fe049a579ce0809a0",
        },
        {
            "createdAt": "2026-12-09T02:07:36Z",
            "isDraft": False,
            "name": "2026.12.09.1102",
            "tagName": "2026.12.09.1102",
        },
    ]
)

NOW = datetime(2026, 12, 9, 12, 0, tzinfo=timezone.utc)


class ListReleasesContractTests(unittest.TestCase):
    def test_parses_recorded_gh_output(self) -> None:
        completed = mock.Mock(stdout=GH_RELEASE_LIST_JSON)
        with mock.patch.object(
            draft_release, "run", return_value=completed
        ) as run_mock:
            releases = draft_release.list_releases("OkiAir914/Morphe-AutoBuilds")
        self.assertEqual(len(releases), 3)
        self.assertEqual(releases[0]["tagName"], "2026.12.05.1217")
        self.assertTrue(releases[0]["isDraft"])
        self.assertEqual(releases[1]["name"], "Automated base APK cache")
        self.assertFalse(releases[2]["isDraft"])
        args = run_mock.call_args.args[0]
        self.assertEqual(args[:3], ["gh", "release", "list"])
        self.assertEqual(
            args[args.index("--json") + 1], "tagName,isDraft,name,createdAt"
        )
        self.assertEqual(args[args.index("--limit") + 1], "1000")

    def test_non_object_entries_are_filtered(self) -> None:
        completed = mock.Mock(stdout='[{"tagName": "x"}, "junk", 42, null]')
        with mock.patch.object(draft_release, "run", return_value=completed):
            self.assertEqual(
                draft_release.list_releases("owner/repo"), [{"tagName": "x"}]
            )

    def test_empty_stdout_means_no_releases(self) -> None:
        completed = mock.Mock(stdout="")
        with mock.patch.object(draft_release, "run", return_value=completed):
            self.assertEqual(draft_release.list_releases("owner/repo"), [])


# Recorded shape of `gh release view <tag> --json
# isDraft,tagName,assets` output.  Asset ``id`` values are GraphQL
# node-id strings (``RA_kwDO...``), NOT numeric REST ids — see the
# delete_asset note in draft_release.py (run #10).  The other asset
# fields are the ones gh emits for this query.
GH_RELEASE_VIEW_JSON = json.dumps(
    {
        "isDraft": True,
        "tagName": "2026.12.09.1102",
        "assets": [
            {
                "apiUrl": "https://api.github.com/repos/OkiAir914/Morphe-AutoBuilds/releases/assets/123456001",
                "contentType": "application/vnd.android.package-archive",
                "createdAt": "2026-12-09T02:07:36Z",
                "downloadCount": 0,
                "id": "RA_kwDOWJwcQM4y2qz3AAAAAExample1",
                "label": "",
                "name": "Discord-v351.11.-.Stable.apk",
                "size": 104857600,
                "state": "uploaded",
                "updatedAt": "2026-12-09T02:08:01Z",
                "url": "https://github.com/OkiAir914/Morphe-AutoBuilds/releases/download/2026.12.09.1102/Discord-v351.11.-.Stable.apk",
            },
            {
                "apiUrl": "https://api.github.com/repos/OkiAir914/Morphe-AutoBuilds/releases/assets/123456002",
                "contentType": "application/json",
                "createdAt": "2026-12-09T02:09:10Z",
                "downloadCount": 1,
                "id": "RA_kwDOWJwcQM4y2qz3AAAAAExample2",
                "label": "",
                "name": "ci-transfer-build-status--discord--venus--discord-venus-build.txt",
                "size": 128,
                "state": "uploaded",
                "updatedAt": "2026-12-09T02:09:10Z",
                "url": "https://github.com/OkiAir914/Morphe-AutoBuilds/releases/download/2026.12.09.1102/ci-transfer-build-status--discord--venus--discord-venus-build.txt",
            },
        ],
    }
)


class ReleaseInfoContractTests(unittest.TestCase):
    def test_parses_recorded_gh_output(self) -> None:
        completed = mock.Mock(
            returncode=0, stdout=GH_RELEASE_VIEW_JSON, stderr=""
        )
        with mock.patch.object(
            draft_release, "run", return_value=completed
        ) as run_mock:
            info = draft_release.release_info(
                "2026.12.09.1102", "OkiAir914/Morphe-AutoBuilds"
            )
        self.assertIsNotNone(info)
        self.assertTrue(info["isDraft"])
        self.assertEqual(info["tagName"], "2026.12.09.1102")
        self.assertEqual(len(info["assets"]), 2)
        first, second = info["assets"]
        # Node-id string ids survive parsing untouched (never coerced
        # to the numeric REST ids the view does not provide).
        self.assertIsInstance(first["id"], str)
        self.assertTrue(first["id"].startswith("RA_kwDO"))
        self.assertEqual(first["name"], "Discord-v351.11.-.Stable.apk")
        self.assertEqual(first["size"], 104857600)
        self.assertEqual(first["state"], "uploaded")
        self.assertEqual(
            second["name"],
            "ci-transfer-build-status--discord--venus--discord-venus-build.txt",
        )
        args, kwargs = run_mock.call_args
        self.assertEqual(
            args[0],
            [
                "gh", "release", "view", "2026.12.09.1102",
                "--repo", "OkiAir914/Morphe-AutoBuilds",
                "--json", "isDraft,tagName,assets,body",
            ],
        )
        # check=False: release_info adjudicates failures itself.
        self.assertEqual(kwargs.get("check"), False)

    def test_non_not_found_gh_failure_raises(self) -> None:
        completed = mock.Mock(
            returncode=1,
            stdout="",
            stderr="HTTP 403: API rate limit exceeded",
        )
        with mock.patch.object(
            draft_release, "run", return_value=completed
        ), mock.patch.object(draft_release.time, "sleep"):
            with self.assertRaises(draft_release.ReleaseInfoError) as ctx:
                draft_release.release_info(
                    "2026.12.09.1102", "OkiAir914/Morphe-AutoBuilds"
                )
        self.assertIn("2026.12.09.1102", str(ctx.exception))
        self.assertIn("rate limit", str(ctx.exception))

    def test_release_not_found_returns_none(self) -> None:
        completed = mock.Mock(
            returncode=1, stdout="", stderr="release not found"
        )
        with mock.patch.object(draft_release, "run", return_value=completed):
            self.assertIsNone(
                draft_release.release_info(
                    "2026.12.09.9999", "OkiAir914/Morphe-AutoBuilds"
                )
            )


class ReleaseCreatedAtTests(unittest.TestCase):
    def test_zulu_timestamp(self) -> None:
        parsed = draft_release._release_created_at(
            {"createdAt": "2026-12-05T03:17:00Z"}
        )
        self.assertEqual(
            parsed, datetime(2026, 12, 5, 3, 17, tzinfo=timezone.utc)
        )

    def test_offset_timestamp_keeps_its_offset(self) -> None:
        parsed = draft_release._release_created_at(
            {"createdAt": "2026-12-05T12:17:00+09:00"}
        )
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed.utcoffset(), timedelta(hours=9))
        self.assertEqual(
            parsed.astimezone(timezone.utc),
            datetime(2026, 12, 5, 3, 17, tzinfo=timezone.utc),
        )

    def test_naive_timestamp_is_treated_as_utc(self) -> None:
        parsed = draft_release._release_created_at(
            {"createdAt": "2026-12-05T03:17:00"}
        )
        self.assertEqual(
            parsed, datetime(2026, 12, 5, 3, 17, tzinfo=timezone.utc)
        )

    def test_malformed_timestamp_returns_none(self) -> None:
        self.assertIsNone(
            draft_release._release_created_at({"createdAt": "not-a-date"})
        )
        self.assertIsNone(
            draft_release._release_created_at({"createdAt": "2026-13-45T99:99:99Z"})
        )

    def test_missing_or_empty_timestamp_returns_none(self) -> None:
        self.assertIsNone(draft_release._release_created_at({}))
        self.assertIsNone(draft_release._release_created_at({"createdAt": ""}))
        self.assertIsNone(draft_release._release_created_at({"createdAt": None}))

    def test_malformed_age_keeps_draft(self) -> None:
        # Unknown age must never delete: the draft may be in flight.
        release = {
            "tagName": "2026.12.05.1217",
            "isDraft": True,
            "name": "",
            "createdAt": "garbage",
        }
        self.assertFalse(
            draft_release.is_stale_run_draft(release, "2026.12.09.1200", now=NOW)
        )

    def test_exactly_24h_boundary(self) -> None:
        # R7-D-10: every pre-existing age fixture was ~4 days old or
        # corrupt, so the exact 24h rail was unpinned.  The rule is
        # "at least 24 hours old" (>= MIN_STALE_DRAFT_AGE): exactly
        # 24h is stale, one minute younger is not.
        def release_at(age: timedelta) -> dict:
            created = NOW - age
            return {
                "tagName": "2026.12.08.1200",
                "isDraft": True,
                "name": "",
                "createdAt": created.strftime("%Y-%m-%dT%H:%M:%SZ"),
            }

        self.assertTrue(
            draft_release.is_stale_run_draft(
                release_at(timedelta(hours=24)), "2026.12.09.1200", now=NOW
            )
        )
        self.assertTrue(
            draft_release.is_stale_run_draft(
                release_at(timedelta(hours=24, minutes=1)), "2026.12.09.1200", now=NOW
            )
        )
        self.assertFalse(
            draft_release.is_stale_run_draft(
                release_at(timedelta(hours=23, minutes=59)), "2026.12.09.1200", now=NOW
            )
        )

    def test_naive_old_timestamp_is_stale(self) -> None:
        release = {
            "tagName": "2026.12.05.1217",
            "isDraft": True,
            "name": "",
            "createdAt": "2026-12-05T03:17:00",  # naive -> UTC, > 24h old
        }
        self.assertTrue(
            draft_release.is_stale_run_draft(release, "2026.12.09.1200", now=NOW)
        )


class ApkOwnerCollisionTests(unittest.TestCase):
    """Two distinct recorded names sanitizing to one asset name must
    fail loudly instead of silently overwriting the owner map."""

    def test_apk_owners_collision_raises(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for folder, filename in (
                ("apk-aaa-s1", "Foo Bar.apk"),
                ("apk-bbb-s2", "Foo.Bar.apk"),
            ):
                sub = root / folder
                sub.mkdir(parents=True)
                app, source = folder.split("-")[1], folder.split("-")[2]
                (sub / "apk-sources.json").write_text(
                    json.dumps(
                        [{"app_name": app, "patch_source": source, "filename": filename}]
                    ),
                    encoding="utf-8",
                )
            with self.assertRaises(RuntimeError) as ctx:
                draft_release._apk_owners(root)
        self.assertIn("Foo Bar.apk", str(ctx.exception))
        self.assertIn("Foo.Bar.apk", str(ctx.exception))

    def test_same_recorded_name_reregistered_is_fine(self) -> None:
        owners: dict[str, tuple[str, str]] = {}
        sources: dict[str, str] = {}
        draft_release._register_apk_owner(owners, sources, "a b.apk", ("x", "y"))
        draft_release._register_apk_owner(owners, sources, "a b.apk", ("x", "y"))
        self.assertEqual(owners["a.b.apk"], ("x", "y"))
        self.assertEqual(owners["a b.apk"], ("x", "y"))

    def test_collect_collision_between_build_outputs_raises(self) -> None:
        status_a = (
            "app=aaa\nsource=s1\nstatus=success\napk=X - 1.apk\n"
        ).encode()
        status_b = (
            "app=bbb\nsource=s2\nstatus=success\napk=X.-.1.apk\n"
        ).encode()
        contents = {
            "ci-transfer-apk-sources--aaa--s1--apk-sources.json": json.dumps(
                [{"app_name": "aaa", "patch_source": "s1", "filename": "aaa-1.apk"}]
            ).encode(),
            "ci-transfer-build-status--aaa--s1--aaa-s1-build.txt": status_a,
            "ci-transfer-build-status--bbb--s2--bbb-s2-build.txt": status_b,
            "X.-.1.apk": b"apk-bytes",
        }

        def fake_download(_tag, _repo, name, destination):
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(contents[name])

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with mock.patch.object(
                draft_release, "list_asset_names", return_value=list(contents)
            ), mock.patch.object(
                draft_release, "release_info",
                return_value={"isDraft": True, "assets": []},
            ), mock.patch.object(
                draft_release, "download_asset", side_effect=fake_download
            ):
                with self.assertRaises(RuntimeError) as ctx:
                    draft_release.collect_assets(
                        "2026.12.09.1200", "owner/repo", root
                    )
        self.assertIn("collision", str(ctx.exception).lower())



class ReadonlyRateLimitRetryTests(unittest.TestCase):
    """Read-only gh calls wait out installation rate limits (2026-12-10)."""

    def _result(self, code, stderr=""):
        return draft_release.subprocess.CompletedProcess(
            ["gh"], code, stdout="", stderr=stderr
        )

    def test_rate_limit_retried_until_success(self) -> None:
        limited = self._result(
            1, "gh: API rate limit exceeded for installation. (HTTP 403)"
        )
        ok = self._result(0)
        with mock.patch.object(
            draft_release, "run", side_effect=[limited, limited, ok]
        ) as run_mock, mock.patch.object(draft_release.time, "sleep"):
            result = draft_release.run_readonly(["gh", "api", "repos/o/r/releases"])
        self.assertEqual(result.returncode, 0)
        self.assertEqual(run_mock.call_count, 3)

    def test_non_rate_limit_failure_not_retried(self) -> None:
        missing = self._result(1, "HTTP 404: Not Found")
        with mock.patch.object(
            draft_release, "run", return_value=missing
        ) as run_mock, mock.patch.object(draft_release.time, "sleep") as sleep_mock:
            result = draft_release.run_readonly(["gh", "api", "repos/o/r/releases"])
        self.assertEqual(result.returncode, 1)
        self.assertEqual(run_mock.call_count, 1)
        sleep_mock.assert_not_called()

    def test_github_5xx_retried_until_success(self) -> None:
        # Back split run 48571405526: draft resolution answered
        # HTTP 504 after the APK was already verified.
        unavailable = self._result(
            1,
            "HTTP 504: We couldn't respond to your request in time. "
            "(https://api.github.com/repos/o/r/releases/tags/2026.12.11.0039)",
        )
        ok = self._result(0)
        with mock.patch.object(
            draft_release, "run", side_effect=[unavailable, ok]
        ) as run_mock, mock.patch.object(draft_release.time, "sleep"):
            result = draft_release.run_readonly(["gh", "api", "repos/o/r/releases"])
        self.assertEqual(result.returncode, 0)
        self.assertEqual(run_mock.call_count, 2)

    def test_garbled_github_response_retried_until_success(self) -> None:
        # Same run: an HTML error page reached gh's JSON parser.
        garbled = self._result(
            1, "invalid character 'o' in literal null (expecting 'u')"
        )
        ok = self._result(0)
        with mock.patch.object(
            draft_release, "run", side_effect=[garbled, garbled, ok]
        ) as run_mock, mock.patch.object(draft_release.time, "sleep"):
            result = draft_release.run_readonly(["gh", "api", "repos/o/r/releases"])
        self.assertEqual(result.returncode, 0)
        self.assertEqual(run_mock.call_count, 3)

    def test_rate_limit_gives_up_at_budget(self) -> None:
        limited = self._result(1, "API rate limit exceeded for installation")
        with mock.patch.object(
            draft_release, "run", return_value=limited
        ) as run_mock, mock.patch.object(draft_release.time, "sleep"):
            result = draft_release.run_readonly(["gh", "api", "repos/o/r/releases"])
        self.assertEqual(result.returncode, 1)
        # Total read budget bounds the retries before the attempt
        # cap: nested sleeps must not outlive the tail job.
        self.assertLess(
            run_mock.call_count, draft_release.READ_RATE_LIMIT_ATTEMPTS
        )
        self.assertGreaterEqual(run_mock.call_count, 2)



class AssertDraftReleaseTests(unittest.TestCase):
    """2026-12-27 audit100 A5: re-run-after-publish guard."""

    def test_published_tag_refused_before_upload(self) -> None:
        with mock.patch.object(
            draft_release, "release_info",
            return_value={"isDraft": False, "tagName": "2026.12.26.2313"},
        ), mock.patch.object(draft_release, "_upload_files") as upload:
            with self.assertRaisesRegex(RuntimeError, "already published"):
                draft_release.assert_draft_release(
                    "2026.12.26.2313", "almeki876/Morphe-AutoBuilds"
                )
            # The upload entrance itself also stops before uploading.
            with tempfile.TemporaryDirectory() as directory:
                asset = Path(directory) / "ci-transfer-x.tar"
                asset.write_bytes(b"x")
                draft_release._DRAFT_PROOF.clear()
                with self.assertRaisesRegex(RuntimeError, "already published"):
                    draft_release.upload_assets(
                        "2026.12.26.2313", "almeki876/Morphe-AutoBuilds",
                        [(asset, None)],
                    )
            upload.assert_not_called()

    def test_draft_tag_passes_for_resume(self) -> None:
        with mock.patch.object(
            draft_release, "release_info",
            return_value={"isDraft": True, "tagName": "2026.12.27.1000"},
        ):
            info = draft_release.assert_draft_release(
                "2026.12.27.1000", "almeki876/Morphe-AutoBuilds"
            )
        self.assertTrue(info["isDraft"])

    def test_missing_release_refused(self) -> None:
        with mock.patch.object(
            draft_release, "release_info", return_value=None
        ):
            with self.assertRaisesRegex(RuntimeError, "does not exist"):
                draft_release.assert_draft_release(
                    "2026.12.27.1000", "almeki876/Morphe-AutoBuilds"
                )

if __name__ == "__main__":
    unittest.main()
