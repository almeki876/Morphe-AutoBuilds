"""2026-12-29 #1784/#1787: withdrawn recorded release + parse round-trip.

mwbra130's recorded v0.0.8 was withdrawn upstream (404) while the
resolved v0.0.4 bundle existed; older-than-recorded kept handing the
dead tag downstream, the source was excluded, and poweramp degraded
as pinned-lookup-failed.  Separately, the recorded APK form
"1031004 (build-1031-bundle-play)" did not round-trip through
parse_candidate (letter-starting versionName), so a newer build
read as a downgrade.
"""

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock
from urllib.error import HTTPError

from scripts import check_upstream_sources, save_successful_state
from src.versioning import (
    VersionCandidate,
    classify_release_change,
    parse_candidate,
)


class ParseCandidateLetterNameTests(unittest.TestCase):
    def test_code_and_letter_name_round_trip(self) -> None:
        candidate = parse_candidate("1031004 (build-1031-bundle-play)")
        self.assertIsNotNone(candidate)
        assert candidate is not None
        self.assertEqual(candidate.name, "build-1031-bundle-play")
        self.assertEqual(candidate.code, "1031004")
        self.assertEqual(
            candidate.describe(), "1031004 (build-1031-bundle-play)"
        )

    def test_describe_round_trip_sweep(self) -> None:
        for name, code in (
            ("build-1031-bundle-play", "1031004"),
            ("8.8.6", "88600"),
            ("beta-2.0", "12345"),
            ("release-candidate", "777"),
            ("v1.2.3", "10203"),
        ):
            original = VersionCandidate(name=name, code=code)
            parsed = parse_candidate(original.describe())
            self.assertIsNotNone(parsed, original.describe())
            assert parsed is not None
            self.assertEqual(parsed.name, name)
            self.assertEqual(parsed.code, code)
            self.assertEqual(parsed.describe(), original.describe())

    def test_classify_updated_and_downgrade_both_directions(self) -> None:
        recorded = parse_candidate("1031004 (build-1031-bundle-play)")
        newer = parse_candidate("1039009 (build-1039-bundle-play)")
        assert recorded is not None and newer is not None
        self.assertEqual(
            classify_release_change(recorded, newer), "updated"
        )
        self.assertEqual(
            classify_release_change(newer, recorded), "downgrade"
        )
        self.assertEqual(
            classify_release_change(recorded, recorded), "unchanged"
        )

    def test_patch_count_suffix_still_not_a_name(self) -> None:
        candidate = parse_candidate("88600 (1 patch)")
        self.assertIsNotNone(candidate)
        assert candidate is not None
        self.assertEqual(candidate.name, "88600")
        self.assertIsNone(candidate.code)


def _http_error(code: int) -> HTTPError:
    return HTTPError("https://example.invalid", code, "x", None, None)


class RecordedReleaseWithdrawnProbeTests(unittest.TestCase):
    def _probe(self, source, side_effect):
        with mock.patch.object(
            check_upstream_sources, "_urlopen_json",
            side_effect=side_effect,
        ) as fetch:
            result = check_upstream_sources._recorded_release_withdrawn(
                source, "v0.0.8"
            )
        request = fetch.call_args.args[0]
        return result, request.full_url

    def test_github_404_is_proven_withdrawal(self) -> None:
        source = {"owner": "mwbra130", "repo": "Retro-Bowl-College"}
        result, url = self._probe(source, _http_error(404))
        self.assertTrue(result)
        self.assertEqual(
            url,
            "https://api.github.com/repos/mwbra130/"
            "Retro-Bowl-College/releases/tags/v0.0.8",
        )

    def test_existing_or_ambiguous_is_not_withdrawal(self) -> None:
        source = {"owner": "o", "repo": "r"}
        for side_effect in (
            lambda req: ({"tag_name": "v0.0.8"}, ""),
            _http_error(403),
            _http_error(500),
            OSError("boom"),
        ):
            result, _url = self._probe(source, side_effect)
            self.assertFalse(result, side_effect)

    def test_gitlab_and_codeberg_urls(self) -> None:
        result, url = self._probe(
            {"owner": "o", "repo": "r", "gitlab": True},
            _http_error(404),
        )
        self.assertTrue(result)
        self.assertEqual(
            url,
            "https://gitlab.com/api/v4/projects/o%2Fr/releases/v0.0.8",
        )
        result, url = self._probe(
            {"owner": "o", "repo": "r", "codeberg": True},
            _http_error(404),
        )
        self.assertTrue(result)
        self.assertEqual(
            url,
            "https://codeberg.org/api/v1/repos/o/r/releases/tags/v0.0.8",
        )


class OlderThanRecordedAdoptionTests(unittest.TestCase):
    def _run_main(self, withdrawn: bool):
        source = {
            "name": "mwbra130",
            "owner": "mwbra130",
            "repo": "Retro-Bowl-College",
            "ref": "latest",
            "gitlab": False,
        }
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            state_file = root / "last-tags.json"
            state_file.write_text(
                json.dumps({"mwbra130": "v0.0.8"}), encoding="utf-8"
            )
            output_file = root / "out.txt"
            env = {
                "GITHUB_OUTPUT": str(output_file),
                "UPSTREAM_SOURCE_HEALTH_FILE": str(root / "health.md"),
            }
            with (
                mock.patch.object(
                    check_upstream_sources, "STATE_FILE", state_file
                ),
                mock.patch.object(
                    check_upstream_sources,
                    "iter_sources_with_errors",
                    return_value=([source], []),
                ),
                mock.patch.object(
                    check_upstream_sources,
                    "resolve_source_tag",
                    return_value="v0.0.4",
                ),
                mock.patch.object(
                    check_upstream_sources,
                    "_recorded_release_withdrawn",
                    return_value=withdrawn,
                ),
                mock.patch.dict(os.environ, env),
            ):
                rc = check_upstream_sources.main()
            outputs = dict(
                line.split("=", 1)
                for line in output_file.read_text().splitlines()
                if "=" in line
            )
            return rc, outputs

    def test_proven_withdrawal_adopts_resolved_as_update(self) -> None:
        rc, outputs = self._run_main(withdrawn=True)
        self.assertEqual(rc, 0)
        self.assertEqual(outputs["any_updated"], "true")
        self.assertEqual(outputs["updated_sources"], "mwbra130")
        self.assertEqual(
            json.loads(outputs["source_tags"]), {"mwbra130": "v0.0.4"}
        )
        self.assertEqual(outputs["source_health_ok"], "true")
        self.assertEqual(json.loads(outputs["source_failures"]), [])
        notes = json.loads(outputs["source_health_notes"])
        self.assertEqual(len(notes), 1)
        self.assertIn("withdrawn", notes[0]["note"])
        self.assertIn("v0.0.8", notes[0]["note"])

    def test_unproven_older_stays_fail_loud(self) -> None:
        rc, outputs = self._run_main(withdrawn=False)
        self.assertEqual(rc, 1)
        self.assertEqual(outputs["any_updated"], "false")
        self.assertEqual(
            json.loads(outputs["source_tags"]), {"mwbra130": "v0.0.8"}
        )
        self.assertEqual(outputs["source_health_ok"], "false")
        self.assertIn("older than recorded", outputs["source_failures"])


class PersistWithdrawnRecordTests(unittest.TestCase):
    def test_proven_withdrawal_rewinds_record(self) -> None:
        state = {"mwbra130": "v0.0.8"}
        save_successful_state.advance_successful_source_tags(
            state,
            {"mwbra130": "v0.0.4"},
            {"mwbra130"},
            set(),
            recorded_withdrawn=lambda source, recorded: (
                source == "mwbra130" and recorded == "v0.0.8"
            ),
        )
        self.assertEqual(state["mwbra130"], "v0.0.4")

    def test_unproven_or_erroring_probe_keeps_record(self) -> None:
        for probe in (
            lambda source, recorded: False,
            mock.Mock(side_effect=OSError("boom")),
            None,
        ):
            state = {"mwbra130": "v0.0.8"}
            save_successful_state.advance_successful_source_tags(
                state,
                {"mwbra130": "v0.0.4"},
                {"mwbra130"},
                set(),
                recorded_withdrawn=probe,
            )
            self.assertEqual(state["mwbra130"], "v0.0.8", probe)


if __name__ == "__main__":
    unittest.main()
