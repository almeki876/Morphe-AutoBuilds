"""E7-U8: the App-Status page distinguishes broken from never-built.

The Status column reads ``run-outcomes-history.jsonl`` (one JSON
object per run, with per-app legs).  A missing file means no history:
every row is "Not yet built".
"""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from scripts import generate_app_status_md as status

HISTORY_LINES = [
    {
        "run_id": 1,
        "run_url": "https://example.invalid/runs/1",
        "created_at": "2026-12-09T00:00:00Z",
        "verify_mode": "full",
        "summary": {},
        "legs": [
            {
                "app": "youtube",
                "source": "morphe",
                "source_name": "Morphe",
                "phase": "Download",
                "status": "success",
                "category": None,
                "version": None,
            },
            {
                "app": "youtube",
                "source": "morphe",
                "source_name": "Morphe",
                "phase": "Build",
                "status": "failure",
                "category": None,
                "version": None,
            },
            {
                "app": "discord",
                "source": "venus",
                "source_name": "Venus",
                "phase": "Download",
                "status": "failure",
                "category": None,
                "version": None,
            },
        ],
    },
    {
        "run_id": 2,
        "run_url": "https://example.invalid/runs/2",
        "created_at": "2026-12-10T00:00:00Z",
        "verify_mode": "full",
        "summary": {},
        "legs": [
            {
                "app": "youtube",
                "source": "morphe",
                "source_name": "Morphe",
                "phase": "Download",
                "status": "success",
                "category": None,
                "version": None,
            },
            {
                "app": "discord",
                "source": "venus",
                "source_name": "Venus",
                "phase": "Download",
                "status": "success",
                "category": None,
                "version": None,
            },
            {
                "app": "discord",
                "source": "venus",
                "source_name": "Venus",
                "phase": "Build",
                "status": "cancelled",
                "category": None,
                "version": None,
            },
            {
                "app": "tiktok",
                "source": "rushiranpise",
                "source_name": "rushiranpise",
                "phase": "Download",
                "status": "success",
                "category": None,
                "version": None,
            },
        ],
    },
    {
        "run_id": 3,
        "run_url": "https://example.invalid/runs/3",
        "created_at": "2026-12-10T01:00:00Z",
        "verify_mode": "download-probe",
        "summary": {},
        "legs": [
            {
                "app": "youtube",
                "source": "morphe",
                "source_name": "Morphe",
                "phase": "Download",
                "status": "success",
                "category": None,
                "version": None,
            }
        ],
    },
]

TARGETS = [
    ("youtube", "morphe"),
    ("discord", "venus"),
    ("tiktok", "rushiranpise"),
    ("never-built", "morphe"),
]


class LoadOutcomesTests(unittest.TestCase):
    def _history_file(self, root: Path) -> Path:
        path = root / "run-outcomes-history.jsonl"
        path.write_text(
            "\n".join(json.dumps(line) for line in HISTORY_LINES)
            + "\nnot json at all\n",
            encoding="utf-8",
        )
        return path

    def test_build_leg_wins_over_download_legs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            outcomes = status.load_outcomes(self._history_file(Path(tmp)))
        # youtube's Build leg failed in run 1; the Download successes
        # in runs 2 and 3 (a probe) must not overwrite that verdict.
        self.assertEqual(outcomes[("youtube", "morphe")], "failure")
        # discord's latest Build leg cancelled in run 2.
        self.assertEqual(outcomes[("discord", "venus")], "cancelled")
        # tiktok only ever downloaded: its Download leg applies.
        self.assertEqual(outcomes[("tiktok", "rushiranpise")], "success")

    def test_missing_history_file_means_no_outcomes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(
                status.load_outcomes(Path(tmp) / "missing.jsonl"), {}
            )

    def test_latest_leg_wins_within_a_phase(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "history.jsonl"
            path.write_text(
                "\n".join(
                    json.dumps(
                        {
                            "run_id": index,
                            "legs": [
                                {
                                    "app": "discord",
                                    "source": "venus",
                                    "phase": "Download",
                                    "status": verdict,
                                }
                            ],
                        }
                    )
                    for index, verdict in enumerate(
                        ["failure", "success"], start=1
                    )
                )
                + "\n",
                encoding="utf-8",
            )
            outcomes = status.load_outcomes(path)
        self.assertEqual(outcomes[("discord", "venus")], "success")


class StatusColumnTests(unittest.TestCase):
    def _outcomes(self) -> dict[tuple[str, str], str]:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "history.jsonl"
            path.write_text(
                "\n".join(json.dumps(line) for line in HISTORY_LINES) + "\n",
                encoding="utf-8",
            )
            return status.load_outcomes(path)

    def test_status_column_values_in_both_languages(self) -> None:
        outcomes = self._outcomes()
        english = status.render({}, TARGETS, {}, "en", outcomes)
        self.assertIn(
            "| App | Patch source | Last built version | "
            "Last successful release | Status |",
            english,
        )
        self.assertIn("| YouTube | Morphe | — | — | Failing — see issue |", english)
        self.assertIn("| Discord | venus | — | — | Cancelled |", english)
        self.assertIn("| TikTok | rushiranpise | — | — | OK |", english)
        self.assertIn("| Never Built | Morphe | — | — | Not yet built |", english)

        japanese = status.render({}, TARGETS, {}, "ja", outcomes)
        self.assertIn(
            "| アプリ | パッチソース | 最終ビルドのバージョン | "
            "最終成功リリース | 状態 |",
            japanese,
        )
        self.assertIn("| YouTube | Morphe | — | — | 失敗中 — Issue参照 |", japanese)
        self.assertIn("| Discord | venus | — | — | キャンセル |", japanese)
        self.assertIn("| TikTok | rushiranpise | — | — | OK |", japanese)
        self.assertIn("| Never Built | Morphe | — | — | 未ビルド |", japanese)

    def test_no_history_means_every_row_is_not_yet_built(self) -> None:
        english = status.render({}, TARGETS, {}, "en", {})
        rows = [
            line
            for line in english.splitlines()
            if line.endswith("| Not yet built |")
        ]
        self.assertEqual(len(rows), len(TARGETS))
        self.assertNotIn("Failing", english)

    def test_render_files_reads_the_history_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state_path = root / "last-tags.json"
            state_path.write_text("{}", encoding="utf-8")
            history_path = root / "history.jsonl"
            history_path.write_text(
                "\n".join(json.dumps(line) for line in HISTORY_LINES) + "\n",
                encoding="utf-8",
            )
            files = status.render_files(
                state_path, root / "details", history_path
            )
            self.assertIn("Failing — see issue", files["Morphe-AutoBuilds-App-Status.md"])
            self.assertIn("失敗中", files["Morphe-AutoBuilds-App-Status.ja.md"])

    def test_cli_accepts_a_history_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = Path(__file__).resolve().parent.parent
            state_path = root / "last-tags.json"
            state_path.write_text("{}", encoding="utf-8")
            history_path = root / "history.jsonl"
            history_path.write_text(
                "\n".join(json.dumps(line) for line in HISTORY_LINES) + "\n",
                encoding="utf-8",
            )
            out_dir = root / "out"
            out_dir.mkdir()
            result = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "scripts.generate_app_status_md",
                    "--state",
                    str(state_path),
                    "--details-root",
                    str(root / "details"),
                    "--history",
                    str(history_path),
                    "--output-dir",
                    str(out_dir),
                ],
                cwd=repo,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(
                "Failing — see issue",
                (out_dir / "Morphe-AutoBuilds-App-Status.md").read_text(
                    encoding="utf-8"
                ),
            )


if __name__ == "__main__":
    unittest.main()
