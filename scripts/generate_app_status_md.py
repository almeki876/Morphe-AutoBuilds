"""Generate the per-app status pages (W3-13).

The pages answer, for every configured app/source target: which
version was last built, and when it last shipped successfully.

- Last built version is the version actually published for that
  app/source leg, read from the release-details archive (the
  per-variant build report).  The ``apk_<app>`` keys in
  ``last-tags.json`` are the latest *resolvable* APK version, which
  is routinely newer than the patch-compatible version that was
  built; printing them as the built version mislabelled 56 of 93
  legs (2026-12-25).
- The last successful release comes from the committed
  release-details archive: its per-release directories are named by
  their minute-granular tags (``YYYY.MM.DD.HHMM``, JST) and hold one
  ``apps/<app>/variants/<source>`` entry per shipped leg, so the
  newest tag containing that leg is its last success.  Keying by app
  alone printed the newest leg's date on every leg of a multi-source
  app (2026-12-25 reinspection A-D3).  The gboard adobo /
  morning-entree config legs ship inside the integrated jason leg,
  so their rows show that leg's version/date with an integrated
  marker instead of "Not yet built".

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
HEALTH_FILE = Path("provider-health-state.json")
EXCLUSIONS_FILE = Path("virustotal_exclusions.json")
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


# Config legs that ship inside another leg's integrated build
# (prepare_matrix.GBOARD_SOURCES): their own variant directory never
# appears in the archive, so the integrated leg's record is theirs.
INTEGRATED_LEGS = {
    ("gboard", "adobo"): ("gboard", "jason"),
    ("gboard", "morning-entree"): ("gboard", "jason"),
    ("gboard", "rambler-enhancements"): ("gboard", "jason"),
    ("gboard", "gboard-tweaks"): ("gboard", "jason"),
    ("gboard", "encarnian"): ("gboard", "jason"),
    ("mi-fitness", "d3vv3"): ("mi-fitness", "callmebeyonder"),
}


def last_successful_releases(
    details_root: Path = DETAILS_ROOT,
) -> dict[tuple[str, str], str]:
    """Map (app, source) -> newest release tag shipping that leg."""
    latest: dict[tuple[str, str], str] = {}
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
            variants_dir = app_dir / "variants"
            if not app_dir.is_dir() or not variants_dir.is_dir():
                continue
            for variant_dir in variants_dir.iterdir():
                key = (app_dir.name, variant_dir.name)
                if variant_dir.is_dir() and key not in latest:
                    latest[key] = tag
    return latest


def published_versions(
    details_root: Path = DETAILS_ROOT,
) -> dict[tuple[str, str], str]:
    """Map (app, source) -> newest published version in the archive.

    Each release directory holds ``apps/<app>/variants/<source>/``
    with a developer build report naming the exact version that
    shipped for that leg.  Newest release tag first; the first
    version found per leg wins.
    """
    versions: dict[tuple[str, str], str] = {}
    if not details_root.is_dir():
        return versions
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
        for app_dir in sorted(apps_dir.iterdir()):
            variants_dir = app_dir / "variants"
            if not app_dir.is_dir() or not variants_dir.is_dir():
                continue
            for variant_dir in sorted(variants_dir.iterdir()):
                key = (app_dir.name, variant_dir.name)
                if not variant_dir.is_dir() or key in versions:
                    continue
                version = ""
                report_path = (
                    variant_dir / "developer" / "build-report.json"
                )
                try:
                    report = json.loads(
                        report_path.read_text(encoding="utf-8")
                    )
                except (OSError, json.JSONDecodeError):
                    report = None
                if isinstance(report, dict):
                    version = str(report.get("version") or "").strip()
                if not version:
                    try:
                        readme = (variant_dir / "README.md").read_text(
                            encoding="utf-8"
                        )
                    except OSError:
                        readme = ""
                    match = re.search(
                        r"^- \*\*Version:\*\* `([^`]+)`",
                        readme,
                        re.MULTILINE,
                    )
                    if match:
                        version = match.group(1).strip()
                if version:
                    versions[key] = version
    return versions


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


def _exclusion_pairs(items) -> set[tuple[str, str]]:
    # The committed root file carries one dummy record with empty
    # app/source (HQ-H-18 schema fixture); that is "no exclusions",
    # explicitly, never a withheld pair.
    pairs = set()
    for item in items:
        pair = (str(item.get("app_name") or ""),
                str(item.get("source") or ""))
        if pair[0] and pair[1]:
            pairs.add(pair)
    return pairs


def load_exclusions(
    path: Path = EXCLUSIONS_FILE,
    details_root: Path = DETAILS_ROOT,
) -> set[tuple[str, str]]:
    """(app, source) pairs withheld by the VirusTotal gate (HQ-C-08).

    Fail-closed (2026-12-25 reinspection D-02): a present but
    unreadable/corrupt exclusions file raises instead of rendering
    every leg "OK".  The root file alone is not the source of truth
    -- it holds a dummy record -- so the release-details archive is
    also read: a leg is withheld when its newest archived exclusion
    is newer than its last published leg in the archive (a later
    clean publish clears it).  Withheld pairs must never render
    "OK".
    """
    from scripts import virustotal_gate

    pairs: set[tuple[str, str]] = set()
    if path.is_file():
        pairs |= _exclusion_pairs(
            virustotal_gate.load_exclusions(path, strict=True))
    if details_root.is_dir():
        published = last_successful_releases(details_root)
        newest_exclusion: dict[tuple[str, str], str] = {}
        for entry in details_root.iterdir():
            if not entry.is_dir() or not _TAG_RE.match(entry.name):
                continue
            archive_file = entry / "virustotal-exclusions.json"
            if not archive_file.is_file():
                continue
            for pair in _exclusion_pairs(virustotal_gate.load_exclusions(
                    archive_file, strict=True)):
                if entry.name > newest_exclusion.get(pair, ""):
                    newest_exclusion[pair] = entry.name
        for pair, tag in newest_exclusion.items():
            if tag > published.get(pair, ""):
                pairs.add(pair)
    return pairs


def load_outcome_details(
    path: Path = HISTORY_FILE,
) -> dict[tuple[str, str], dict]:
    """Per-pair detail from the latest deciding leg (HQ-H-40/M-61/M-63).

    Returns ``{(app, source): {"status", "version", "run_url",
    "issue_url", "category"}}`` using the same Build-over-Download
    precedence as :func:`load_outcomes`.  ``version`` is the leg's own
    version, so the page can show per-source versions instead of one
    app-level value collapsed across sources (HQ-M-61).
    """
    build: dict[tuple[str, str], dict] = {}
    download: dict[tuple[str, str], dict] = {}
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
        run_url = str(record.get("run_url") or "")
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
            detail = {
                "status": status,
                "version": str(leg.get("version") or ""),
                "run_url": str(leg.get("run_url") or run_url),
                "issue_url": str(leg.get("issue_url") or ""),
                "category": str(leg.get("category") or ""),
            }
            if phase == "Build":
                build[(app, source)] = detail
            elif phase == "Download":
                download[(app, source)] = detail
    details = dict(download)
    details.update(build)
    return details


def _provider_labels() -> dict[str, str]:
    # Lazy: this page is regenerated by a no-deps CI job, so module
    # import must stay stdlib-only; src.providers pulls third-party
    # packages.  Labels are resolved when rendering actually happens.
    from src import providers

    return {
        **{key: value[0] for key, value in providers.DETAILS.items()},
        providers.GOOGLE_PLAY_PROVIDER: "Google Play",
    }


def load_provider_health(path: Path = HEALTH_FILE) -> dict:
    """Persisted provider-health state; missing file = empty state.

    Corrupt state raises (via provider_breaker.load_state): the
    provider-order section must not publish guessed history as fact.
    """
    from src import provider_breaker

    if not path.is_file():
        return provider_breaker.empty_state()
    return provider_breaker.load_state(path)


def build_provider_info(
    apps: list[str], health: dict
) -> dict[str, dict]:
    """Per-app provider order / last success / basis counts (15:29).

    Basis counts come from the persisted per-(app, provider)
    counters; gate rejections are shown separately because they are
    our own gates' verdicts, never provider failures.
    """
    from src import provider_breaker, providers

    info: dict[str, dict] = {}
    for app in dict.fromkeys(apps):
        info[app] = {
            "order": providers.provider_order(app, health_state=health),
            "last_success": provider_breaker.last_successful_provider(health, app),
            "basis": provider_breaker.app_provider_stats(health, app),
        }
    return info


def format_provider_info(info: dict, language: str = "en") -> str:
    """One-line rendering of one app's provider-order info."""
    labels = _provider_labels()
    order = " → ".join(
        labels.get(provider, provider) for provider in info.get("order", ())
    )
    last = info.get("last_success")
    last_label = labels.get(last, last) if last else "—"
    basis = info.get("basis") or {}
    if language == "ja":
        head = f"順位: {order} / 最後に成功: {last_label} / 根拠: "
        empty = "履歴なし"
        fmt = "{name} 成功{s}・失敗{f}・ゲート却下{g}"
    else:
        head = f"Order: {order} / Last successful: {last_label} / Basis: "
        empty = "no history"
        fmt = "{name} ok {s} / fail {f} / gate-rejected {g}"
    if not basis:
        return head + empty
    parts = [
        fmt.format(
            name=labels.get(provider, provider),
            s=int(entry.get("successes", 0) or 0),
            f=int(entry.get("failures", 0) or 0),
            g=int(entry.get("gate_rejections", 0) or 0),
        )
        for provider, entry in basis.items()
        if isinstance(entry, dict)
    ]
    return head + ("; ".join(parts) if parts else empty)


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
            "Status column cross-checks `run-outcomes-history.jsonl` "
            "against publication evidence: OK requires a version "
            "and a successful release, intentional holds read Skipped "
            "with their reason, and failure/withheld rows are never "
            "overwritten by older publication evidence."
        ),
        "header": (
            "| App | Patch source | Last built version | "
            "Last successful release | Status |"
        ),
        "status": {
            "success": "OK",
            "failure": "Failing — see issue",
            "cancelled": "Cancelled",
            "unrecorded": "Not yet built",
            "unknown": "Status unknown",
            "skipped": "Skipped",
            "withheld": "Withheld (VirusTotal)",
        },
        "not_built": "Not yet built",
        "generated": "Generated",
        "stale": "Stale — no build activity for over 7 days; treat as out of date.",
        "withheld_note": "Withheld by the VirusTotal gate; not distributed.",
        "integrated": "Included in the {source} build",
    },
    "ja": {
        "title": "# アプリの状態",
        "switch": "[English](Morphe-AutoBuilds-App-Status.md) | 日本語",
        "intro": (
            "設定されている全アプリ・パッチソースについて、最終ビルドのバージョンと最終成功リリース（日時、日本時間）をまとめます。"
            "`last-tags.json` とリリース詳細アーカイブから生成され、ビルド結果の保存時とダウンロードカタログの更新時に再生成されます。"
            "状態の列は `run-outcomes-history.jsonl` と公開実績を突き合わせて表示します。"
            "OKはバージョンと成功リリースの両方がある場合のみで、意図的な保留は理由付きでスキップと表示し、"
            "失敗・差し止めは過去の公開実績で上書きしません。"
        ),
        "header": "| アプリ | パッチソース | 最終ビルドのバージョン | 最終成功リリース | 状態 |",
        "status": {
            "success": "OK",
            "failure": "失敗中 — Issue参照",
            "cancelled": "キャンセル",
            "unrecorded": "未ビルド",
            "unknown": "状態不明",
            "skipped": "スキップ",
            "withheld": "差し止め中（VirusTotal）",
        },
        "not_built": "未ビルド",
        "generated": "生成日時",
        "stale": "古い情報です — 7日以上ビルドの記録がありません。",
        "withheld_note": "VirusTotalゲートで差し止め中のため配布していません。",
        "integrated": "{source}版に統合",
    },
}


def _status_cell(
    status: str | None,
    language: str = "en",
    detail: dict | None = None,
) -> str:
    """Display text for one pair's latest outcome (E7-U8).

    ``None`` (no history record) is "Not yet built".  Every internal
    status string is mapped to a localized label (HQ-L-50): unknown
    values render the localized "Status unknown" label, never the
    raw internal string.  Failure rows link their issue when the
    history carries one, else the workflow run (HQ-H-40/HQ-M-63) —
    the same wording in both languages.
    """
    text = _TEXT[language]
    if status is None:
        return text["not_built"]
    label = text["status"].get(status)
    if label is None:
        return text["status"]["unknown"]
    if status == "failure" and detail:
        link = detail.get("issue_url") or detail.get("run_url")
        if link:
            return f"{label}: [{link}]({link})"
        if detail.get("category"):
            return f"{label} ({detail['category']})"
    return label


def load_skipped_legs(
    config_path: Path = Path("my-patch-config.json"),
) -> dict[tuple[str, str], str]:
    """(app, source) -> skip_reason for intentionally skipped legs.

    A leg configured ``skip_build: true`` (or ``enabled: false``)
    with a recorded reason is a deliberate hold, not a failure:
    the page must say Skipped with the reason instead of replaying
    its pre-skip failure history (2026-12-26 google-camera / gta /
    minecraft).  Fail-closed: an unreadable or malformed config
    raises and fails generation -- silently rendering without the
    skip information would resurrect the misleading Failing rows.
    A skip entry without a reason is not rendered as Skipped;
    validate_repository rejects it at the gate.
    """
    raw = json.loads(config_path.read_text(encoding="utf-8"))
    entries = raw.get("patch_list") if isinstance(raw, dict) else None
    if not isinstance(entries, list):
        raise ValueError(
            f"{config_path}: expected an object with a patch_list array"
        )
    skipped: dict[tuple[str, str], str] = {}
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        if entry.get("skip_build") is True or entry.get("enabled") is False:
            reason = str(entry.get("skip_reason") or "").strip()
            app = str(entry.get("app_name") or "")
            source = str(entry.get("source") or "")
            if reason and app and source:
                skipped[(app, source)] = reason
    return skipped


def render(
    state: dict,
    targets: list[tuple[str, str]],
    releases: dict[tuple[str, str], str],
    language: str = "en",
    outcomes: dict[tuple[str, str], str] | None = None,
    *,
    exclusions: set[tuple[str, str]] | None = None,
    details: dict[tuple[str, str], dict] | None = None,
    generated_at: str = "",
    stale: bool = False,
    provider_info: dict[str, dict] | None = None,
    published: dict[tuple[str, str], str] | None = None,
    provider_error: str = "",
    skipped: dict[tuple[str, str], str] | None = None,
) -> str:
    text = _TEXT[language]
    lines = [
        text["title"],
        "",
        text["switch"],
        "",
        text["intro"],
        "",
    ]
    # HQ-M-60/HQ-M-64: generation timestamp + stale flag, so an old
    # page is visibly old instead of indistinguishable from current.
    if generated_at:
        lines.append(f"- {text['generated']}: {generated_at}")
        if stale:
            lines.append(f"- ⚠️ {text['stale']}")
        lines.append("")
    lines += [
        text["header"],
        "| --- | --- | --- | --- | --- |",
    ]
    withheld = exclusions or set()
    for app, source in targets:
        # The published version for this leg decides.  The
        # app-level ``apk_<app>`` anchor is the latest resolvable
        # APK version, not the built one, and must never be printed
        # as the last built version (2026-12-25).
        detail = (details or {}).get((app, source)) or {}
        integrated = INTEGRATED_LEGS.get((app, source))
        version = (
            str((published or {}).get((app, source)) or "").strip()
            or str(state.get(f"apk_{app}__{source}") or "").strip()
            or str(detail.get("version") or "").strip()
            or (
                str((published or {}).get(integrated) or "").strip()
                if integrated
                else ""
            )
        )
        version_cell = f"`{version}`" if version else "—"
        tag = releases.get((app, source)) or (
            releases.get(integrated) if integrated else None
        )
        release_cell = _format_tag(tag) if tag else "—"
        if (app, source) in (skipped or {}):
            reason = (skipped or {})[(app, source)]
            reason = reason.replace("|", r"\|").replace("\n", " ")
            status_cell = f"{text['status']['skipped']} — {reason}"
        elif integrated and (app, source) not in (outcomes or {}):
            status_cell = text["integrated"].format(
                source=SOURCE_LABELS.get(integrated[1], integrated[1])
            )
        elif (app, source) in withheld:
            # HQ-C-08: withheld apps are shown withheld, never "OK".
            status_cell = text["status"]["withheld"]
        else:
            outcome = (outcomes or {}).get((app, source))
            # Cross-check history against publication evidence
            # (2026-12-26): XRecorder/hoodles had a published
            # version+date but no history record and rendered
            # "Not yet built"; the inverse (history success, no
            # published version/date) rendered OK.  Publication
            # evidence wins over a missing record, and OK requires
            # it.  failure/cancelled/withheld are never overwritten.
            # Both halves are required: a tag without a published
            # version (or the reverse) is not evidence a user can
            # download that leg, so it must not render OK.
            has_published = bool(tag and version)
            if outcome in (None, "unrecorded") and has_published:
                outcome = "success"
            elif outcome == "success" and not has_published:
                outcome = "unknown"
            status_cell = _status_cell(outcome, language, detail)
        lines.append(
            f"| {app_label(app)} | {SOURCE_LABELS.get(source, source)} "
            f"| {version_cell} | {release_cell} | {status_cell} |"
        )
    if provider_error:
        # D-03: a failed provider-info build must be visible on the
        # page, not a silently missing section.
        lines += ["", f"Provider order unavailable: {provider_error}", ""]
    if provider_info:
        # さき 15:29: the per-app provider order must be visible --
        # current order, last successful provider, and the success /
        # failure basis it was computed from.
        lines += [
            "",
            "## 取得元の順位 (Provider order)" if language == "ja" else "## Provider order",
            "",
        ]
        for app in dict.fromkeys(app for app, _source in targets):
            if app in provider_info:
                lines.append(
                    f"- **{app_label(app)}**: "
                    f"{format_provider_info(provider_info[app], language)}"
                )
    return "\n".join(lines) + "\n"


def _now_jst() -> str:
    from datetime import datetime, timedelta, timezone

    jst = timezone(timedelta(hours=9), name="JST")
    return datetime.now(jst).strftime("%Y-%m-%d %H:%M JST")


def _is_stale(history_path: Path, *, days: int = 7) -> bool:
    """Stale when the newest history record is older than ``days`` (HQ-M-64)."""
    from datetime import datetime, timedelta, timezone

    latest = None
    try:
        lines = history_path.read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        return False
    for line in lines:
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue
        raw = str(record.get("created_at") or "") if isinstance(record, dict) else ""
        if not raw:
            continue
        try:
            parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        except ValueError:
            continue
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        latest = parsed if latest is None or parsed > latest else latest
    if latest is None:
        return False
    return datetime.now(timezone.utc) - latest > timedelta(days=days)


def render_files(
    state_path: Path = STATE_FILE,
    details_root: Path = DETAILS_ROOT,
    history_path: Path = HISTORY_FILE,
    exclusions_path: Path = EXCLUSIONS_FILE,
    health_path: Path = HEALTH_FILE,
    config_path: Path = Path("my-patch-config.json"),
) -> dict[str, str]:
    state = load_state(state_path)
    targets = configured_target_order(config_path)
    skipped = load_skipped_legs(config_path)
    releases = last_successful_releases(details_root)
    published = published_versions(details_root)
    outcomes = load_outcomes(history_path)
    details = load_outcome_details(history_path)
    exclusions = load_exclusions(exclusions_path, details_root)
    generated_at = _now_jst()
    stale = _is_stale(history_path)
    provider_error = ""
    try:
        health = load_provider_health(health_path)
        provider_info = build_provider_info([app for app, _ in targets], health)
    except Exception as error:  # surfaced on the page, not swallowed
        print(f"::warning::provider order unavailable: {error}",
              file=sys.stderr)
        provider_info = None
        provider_error = str(error)
    return {
        EN_FILE.name: render(
            state, targets, releases, "en", outcomes,
            exclusions=exclusions, details=details,
            generated_at=generated_at, stale=stale,
            provider_info=provider_info, published=published,
            provider_error=provider_error, skipped=skipped,
        ),
        JA_FILE.name: render(
            state, targets, releases, "ja", outcomes,
            exclusions=exclusions, details=details,
            generated_at=generated_at, stale=stale,
            provider_info=provider_info, published=published,
            provider_error=provider_error, skipped=skipped,
        ),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--state", type=Path, default=STATE_FILE)
    parser.add_argument("--details-root", type=Path, default=DETAILS_ROOT)
    parser.add_argument("--history", type=Path, default=HISTORY_FILE)
    parser.add_argument("--exclusions", type=Path, default=EXCLUSIONS_FILE)
    parser.add_argument("--health", type=Path, default=HEALTH_FILE)
    parser.add_argument("--output-dir", type=Path, default=Path("."))
    args = parser.parse_args()
    files = render_files(
        args.state, args.details_root, args.history, args.exclusions, args.health
    )
    for name in (EN_FILE.name, JA_FILE.name):
        destination = args.output_dir / name
        destination.write_text(files[name], encoding="utf-8")
        print(f"App status page generated: {destination}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
