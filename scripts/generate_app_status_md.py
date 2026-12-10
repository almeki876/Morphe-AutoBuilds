"""Generate the per-app status pages (W3-13).

The pages answer, for every configured app/source target: which
version was last built, and when it last shipped successfully.

- Last built version comes from ``last-tags.json`` (the ``apk_<app>``
  keys that save_successful_state advances only after a release is
  published).
- The last successful release comes from the committed
  release-details archive: its per-release directories are named by
  their minute-granular tags (``YYYY.MM.DD.HHMM``, JST) and hold one
  ``apps/<app>`` entry per shipped app, so the newest tag containing
  the app is its last success.

The pages are regenerated wherever the download catalogs are
regenerated: the persist step of save_successful_state and the
refresh-download-links job in operations.yml.

The Status column comes from ``run-outcomes-history.jsonl`` at the
repository root (one JSON object per run, with per-app ``legs``) when
that file exists; without it every row says "Not yet built".
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from scripts.generate_direct_download_md import (
    SOURCE_LABELS,
    app_label,
    configured_target_order,
)

STATE_FILE = Path("last-tags.json")
DETAILS_ROOT = Path("release-details")
HISTORY_FILE = Path("run-outcomes-history.jsonl")
EN_FILE = Path("Morphe-AutoBuilds-App-Status.md")
JA_FILE = Path("Morphe-AutoBuilds-App-Status.ja.md")

_TAG_RE = re.compile(r"^(\d{4})\.(\d{2})\.(\d{2})\.(\d{2})(\d{2})$")


def load_state(path: Path = STATE_FILE) -> dict:
    """Read last-tags.json; a missing file means "nothing recorded".

    A corrupt file raises, matching the fail-closed stance of the
    other last-tags readers: rendering a status page from a guessed
    state would publish wrong versions as fact.
    """
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return {}
    state = json.loads(text)
    if not isinstance(state, dict):
        raise ValueError("last-tags.json must contain a JSON object")
    return state


def last_successful_releases(
    details_root: Path = DETAILS_ROOT,
) -> dict[str, str]:
    """Map app slug -> newest release tag whose archive contains it."""
    latest: dict[str, str] = {}
    if not details_root.is_dir():
        return latest
    tags = sorted(
        (
            entry.name
            for entry in details_root.iterdir()
            if entry.is_dir() and _TAG_RE.match(entry.name)
        ),
        reverse=True,
    )
    for tag in tags:
        apps_dir = details_root / tag / "apps"
        if not apps_dir.is_dir():
            continue
        for app_dir in apps_dir.iterdir():
            if app_dir.is_dir() and app_dir.name not in latest:
                latest[app_dir.name] = tag
    return latest


def load_outcomes(path: Path = HISTORY_FILE) -> dict[tuple[str, str], str]:
    """Latest outcome status per (app, source) pair from the history file.

    Each line is one run: ``{"run_id", "run_url", "created_at",
    "verify_mode", "summary", "legs": [{"app", "source", "phase",
    "status", ...}]}``.  Later lines are newer runs.  For a pair, the
    latest Build leg wins when the pair has any Build leg; otherwise
    the latest Download leg (a download-only run must not overwrite a
    build's verdict).  A missing file means no history at all; a
    malformed line is skipped, never fatal.  Unknown phases are
    ignored: only Download/Build legs carry the per-pair outcome the
    status column reports.
    """
    build: dict[tuple[str, str], str] = {}
    download: dict[tuple[str, str], str] = {}
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        return {}
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(record, dict):
            continue
        legs = record.get("legs")
        if not isinstance(legs, list):
            continue
        for leg in legs:
            if not isinstance(leg, dict):
                continue
            app = str(leg.get("app") or "")
            source = str(leg.get("source") or "")
            status = str(leg.get("status") or "")
            phase = str(leg.get("phase") or "")
            if not app or not source or not status:
                continue
            if phase == "Build":
                build[(app, source)] = status
            elif phase == "Download":
                download[(app, source)] = status
    outcomes = dict(download)
    outcomes.update(build)
    return outcomes


def _format_tag(tag: str) -> str:
    match = _TAG_RE.match(tag)
    if not match:
        return tag
    year, month, day, hour, minute = match.groups()
    return f"{year}-{month}-{day} {hour}:{minute}"


_TEXT = {
    "en": {
        "title": "# App Status",
        "switch": "English | [日本語](Morphe-AutoBuilds-App-Status.ja.md)",
        "intro": (
            "Last built version and last successful release (date and "
            "time, JST) for every configured app and patch source. "
            "Generated from `last-tags.json` and the release-details "
            "archive, and regenerated whenever build results are "
            "persisted or the download catalogs are refreshed. The "
            "Status column comes from `run-outcomes-history.jsonl` "
            "when it exists; without it every row says Not yet built."
        ),
        "header": (
            "| App | Patch source | Last built version | "
            "Last successful release | Status |"
        ),
        "status": {
            "success": "OK",
            "failure": "Failing — see issue",
            "cancelled": "Cancelled",
        },
        "not_built": "Not yet built",
    },
    "ja": {
        "title": "# アプリの状態",
        "switch": "[English](Morphe-AutoBuilds-App-Status.md) | 日本語",
        "intro": (
            "設定されている全アプリ・パッチソースについて、最終ビルドのバージョンと最終成功リリース（日時、日本時間）をまとめます。"
            "`last-tags.json` とリリース詳細アーカイブから生成され、ビルド結果の保存時とダウンロードカタログの更新時に再生成されます。"
            "状態の列は `run-outcomes-history.jsonl` がある場合にその記録から表示し、ない場合はすべて未ビルドになります。"
        ),
        "header": "| アプリ | パッチソース | 最終ビルドのバージョン | 最終成功リリース | 状態 |",
        "status": {
            "success": "OK",
            "failure": "失敗中",
            "cancelled": "キャンセル",
        },
        "not_built": "未ビルド",
    },
}


def _status_cell(
    status: str | None, language: str = "en"
) -> str:
    """Display text for one pair's latest outcome (E7-U8).

    ``None`` (no history record) is "Not yet built"; an unrecognised
    status string is shown as-is rather than forced into a bucket.
    """
    text = _TEXT[language]
    if status is None:
        return text["not_built"]
    return text["status"].get(status, status)


def render(
    state: dict,
    targets: list[tuple[str, str]],
    releases: dict[str, str],
    language: str = "en",
    outcomes: dict[tuple[str, str], str] | None = None,
) -> str:
    text = _TEXT[language]
    lines = [
        text["title"],
        "",
        text["switch"],
        "",
        text["intro"],
        "",
        text["header"],
        "| --- | --- | --- | --- | --- |",
    ]
    for app, source in targets:
        version = str(state.get(f"apk_{app}") or "").strip()
        version_cell = f"`{version}`" if version else "—"
        tag = releases.get(app)
        release_cell = _format_tag(tag) if tag else "—"
        lines.append(
            f"| {app_label(app)} | {SOURCE_LABELS.get(source, source)} "
            f"| {version_cell} | {release_cell} | "
            f"{_status_cell((outcomes or {}).get((app, source)), language)} |"
        )
    return "\n".join(lines) + "\n"


def render_files(
    state_path: Path = STATE_FILE,
    details_root: Path = DETAILS_ROOT,
    history_path: Path = HISTORY_FILE,
) -> dict[str, str]:
    state = load_state(state_path)
    targets = configured_target_order()
    releases = last_successful_releases(details_root)
    outcomes = load_outcomes(history_path)
    return {
        EN_FILE.name: render(state, targets, releases, "en", outcomes),
        JA_FILE.name: render(state, targets, releases, "ja", outcomes),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--state", type=Path, default=STATE_FILE)
    parser.add_argument("--details-root", type=Path, default=DETAILS_ROOT)
    parser.add_argument("--history", type=Path, default=HISTORY_FILE)
    parser.add_argument("--output-dir", type=Path, default=Path("."))
    args = parser.parse_args()
    state = load_state(args.state)
    targets = configured_target_order()
    releases = last_successful_releases(args.details_root)
    outcomes = load_outcomes(args.history)
    for name, language in ((EN_FILE.name, "en"), (JA_FILE.name, "ja")):
        destination = args.output_dir / name
        destination.write_text(
            render(state, targets, releases, language, outcomes),
            encoding="utf-8",
        )
        print(f"App status page generated: {destination}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
