"""Generate persistent, navigable details for one published APK release.

Hierarchy:
  release-details/<tag>/README.md
    -> apps/<app>/README.md
       -> variants/<source>/README.md
          -> patches.md
          -> apk-source.md
          -> virustotal.md
          -> build.md
          -> developer/README.md

Gboard ships four side-by-side legs. Its ``jason`` matrix variant is an
integrated six-source build; PixelBoard, Panta and GboardSamsung are
separate variants in the same Release and are never collapsed into it.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote

from scripts import virustotal_gate
from scripts.release_notes import (
    APP_LABELS,
    SOURCE_LABELS,
    _reconcile_exclusion_records,
    _source_url,
    _vt_verdict_lines,
)
def _load_redact_secrets():
    """Load src/redaction.py by path (HQ-C-07).

    Importing the ``src`` package would pull curl_cffi/PyGithub at
    import time and break the stdlib-only (no-deps) import contract
    for this script; the by-path pattern matches
    scripts/report_build_failure.py.
    """
    import importlib.util

    path = Path(__file__).resolve().parent.parent / "src" / "redaction.py"
    spec = importlib.util.spec_from_file_location("_morphe_redaction", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)  # type: ignore[union-attr]
    return module.redact_secrets


redact_secrets = _load_redact_secrets()
from scripts.virustotal_report import (
    TOLERATED_VERDICT,
    is_passing_verdict,
    tolerated_engines,
)


GBOARD_SOURCES = (
    "jason", "adobo", "morning-entree", "rambler-enhancements",
    "gboard-tweaks", "encarnian",
)
GBOARD_CONFLICT_SUPPRESSED = {
    "adobo": {
        "Enable OCR feature",
        "Enable access points menu redesign",
        "Enable key shape selection",
    },
    "morning-entree": {"Change package name"},
    "rambler-enhancements": {"App Name & ID"},
    "gboard-tweaks": {"KeyShortcut"},
    "encarnian": {
        "Encarnian Frosted Glass",
        "Rounded Keyboard Panel + Toolbar Clearance",
    },
}


def _args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--tag", default=os.getenv("RELEASE_TAG", ""))
    parser.add_argument(
        "--repository",
        default=os.getenv("GITHUB_REPOSITORY", "almeki876/Morphe-AutoBuilds"),
    )
    parser.add_argument("--run-url", default=os.getenv("RUN_URL", ""))
    parser.add_argument("--build-results", type=Path, default=Path("details-input/build"))
    parser.add_argument("--download-results", type=Path, default=Path("details-input/download"))
    parser.add_argument("--base-inputs", type=Path, default=Path("details-input/base"))
    parser.add_argument("--virustotal", type=Path, default=Path("virustotal_base_results.json"))
    parser.add_argument("--virustotal-exclusions", type=Path, default=virustotal_gate.DEFAULT_EXCLUSIONS_PATH)
    parser.add_argument("--output-root", type=Path, default=Path("release-details"))
    parser.add_argument("--release-notes", type=Path, default=Path("release-notes-details.md"))
    parser.add_argument("--reconcile-exclusions", type=Path, default=None)
    parser.add_argument("--release-assets", type=Path, default=Path("release-apks"))
    parser.add_argument("--sha256sums", type=Path, default=Path("SHA256SUMS.txt"))
    return parser.parse_args()


def _read_json(path: Path) -> object | None:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def _safe(value: object) -> str:
    return str(value or "-").replace("|", r"\|").replace("\n", " ")


def _label_app(app: str) -> str:
    return APP_LABELS.get(app, app)


def _label_source(source: str) -> str:
    return SOURCE_LABELS.get(source, source)


def _source_display(app: str, source: str) -> str:
    if app == "gboard" and source == "jason":
        return "Jason + Adobo + Morning-Entree + Rambler Enhancements + GboardTweaks + Encarnian (6-source integrated)"
    if app == "mi-fitness" and source == "callmebeyonder":
        return "callMeBeyonder + d3vv3 (2-source integrated)"
    return _label_source(source)


def _repo_url(repository: str, path: str) -> str:
    encoded = "/".join(quote(part) for part in path.split("/"))
    return f"https://github.com/{repository}/blob/main/{encoded}"


def _load_reports(root: Path) -> list[dict]:
    """Load build reports deterministically; corrupt reports surface.

    HQ-M-45: a report file that cannot be parsed (or lacks the
    identity fields) must fail generation loudly instead of being
    silently dropped, which would quietly shrink the "included" set.
    HQ-L-31: paths are visited in sorted order and the final sort
    carries the path as an explicit tie-breaker.
    """
    reports: list[dict] = []
    for path in sorted(root.rglob("*.json")) if root.exists() else ():
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ValueError(f"corrupt build report {path}: {exc}") from exc
        if not (
            isinstance(payload, dict) and payload.get("app_name") and payload.get("source")
        ):
            raise ValueError(
                f"corrupt build report {path}: not an object with app_name/source"
            )
        item = dict(payload)
        item["_path"] = str(path)
        reports.append(item)
    return sorted(
        reports,
        key=lambda item: (
            str(item.get("app_name")),
            str(item.get("source")),
            str(item.get("_path")),
        ),
    )


def _load_origins(root: Path) -> list[dict]:
    origins: list[dict] = []
    if not root.exists():
        return origins
    for path in sorted(root.rglob("origin.json")):
        payload = _read_json(path)
        if isinstance(payload, dict) and payload.get("app_name"):
            item = dict(payload)
            item["_path"] = str(path)
            origins.append(item)
    for path in sorted(root.rglob("apk-sources.json")):
        payload = _read_json(path)
        if isinstance(payload, list):
            origins.extend(
                {**item, "_path": str(path)}
                for item in payload
                if isinstance(item, dict) and item.get("app_name")
            )
    unique: dict[tuple[str, str, str], dict] = {}
    for item in origins:
        key = (
            str(item.get("app_name") or ""),
            str(item.get("patch_source") or ""),
            str(item.get("architecture") or ""),
        )
        # Deterministic: origins arrive in sorted-path order, so the
        # first record for a key wins and later duplicates never
        # depend on filesystem iteration order (HQ-L-31).
        unique.setdefault(key, item)
    return sorted(
        unique.values(),
        key=lambda item: (
            str(item.get("app_name") or ""),
            str(item.get("patch_source") or ""),
            str(item.get("architecture") or ""),
            str(item.get("_path") or ""),
        ),
    )


def _load_vt(path: Path) -> dict:
    payload = _read_json(path)
    return payload if isinstance(payload, dict) else {"results": [], "failures": []}


def _load_patch_config() -> list[dict]:
    payload = _read_json(Path("my-patch-config.json"))
    if not isinstance(payload, dict):
        return []
    return [
        item for item in payload.get("patch_list", []) if isinstance(item, dict)
    ]


def _gboard_supplemental_selections(config: list[dict]) -> dict[str, set[str]]:
    result: dict[str, set[str]] = {}
    for app, sources in (
        ("gboard", GBOARD_SOURCES[1:]),
        ("mi-fitness", ("callmebeyonder", "d3vv3")),
    ):
     for source in sources:
        requested: set[str] = set()
        for item in config:
            if item.get("app_name") == app and item.get("source") == source:
                requested = {
                    str(name)
                    for name in item.get("force_enable", [])
                    if str(name).strip()
                }
                break
        result[source] = requested - GBOARD_CONFLICT_SUPPRESSED.get(source, set())
    return result


def _patch_entries(source: str) -> dict[str, dict]:
    payload = _read_json(Path("tools") / source / "patches-list.json")
    raw = payload.get("patches") if isinstance(payload, dict) else payload
    if not isinstance(raw, list):
        return {}
    result: dict[str, dict] = {}
    for entry in raw:
        if not isinstance(entry, dict):
            continue
        name = str(entry.get("name") or "").strip()
        if name:
            result[name.casefold()] = entry
    return result


def _description(entry: dict | None) -> str:
    if not entry:
        return "Upstream metadataに説明がありません。"
    for key in ("description", "shortDescription", "summary"):
        value = entry.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip().replace("\n", " ")
    return "Upstream metadataに説明がありません。"


def _source_tag(source: str) -> str:
    payload = _read_json(Path("last-tags.json"))
    if not isinstance(payload, dict):
        return ""
    aliases = {"revanced-anddea": "anddea"}
    return str(
        payload.get(source) or payload.get(aliases.get(source, "")) or ""
    )


def _patch_source_for(
    app: str,
    default_source: str,
    patch: str,
    gboard_extra: dict[str, set[str]],
) -> str:
    if (app, default_source) not in (
        ("gboard", "jason"),
        ("mi-fitness", "callmebeyonder"),
    ):
        return default_source
    for source, names in gboard_extra.items():
        if patch in names:
            return source
    return "jason" if app == "gboard" else "callmebeyonder"


def _origin_sort_key(item: dict) -> tuple[str, str, str, str]:
    return (
        str(item.get("patch_source") or ""),
        str(item.get("architecture") or ""),
        str(item.get("version") or ""),
        str(item.get("_path") or ""),
    )


def _find_origin(origins: list[dict], app: str, source: str) -> dict | None:
    """Explicit, deterministic provenance attribution (HQ-L-31).

    Exact (app, patch_source) matches win; among several, the first
    in the sorted order (patch_source, architecture, version, path)
    is chosen -- never an arbitrary filesystem-order hit.  The
    any-source fallback for the same app follows the same order.
    """
    exact = sorted(
        (
            item
            for item in origins
            if item.get("app_name") == app and item.get("patch_source") == source
        ),
        key=_origin_sort_key,
    )
    if exact:
        return exact[0]
    any_app = sorted(
        (item for item in origins if item.get("app_name") == app),
        key=_origin_sort_key,
    )
    return any_app[0] if any_app else None


def _find_vt(vt: dict, app: str, source: str) -> list[dict]:
    results = vt.get("results") if isinstance(vt, dict) else []
    return [
        item
        for item in (results or [])
        if isinstance(item, dict)
        and virustotal_gate.file_matches_pair(
            str(item.get("file") or ""), app, source
        )
    ]


def _copy_or_text(source: Path | None, target: Path, fallback: str) -> None:
    """Write a status excerpt, redacted (HQ-C-07 / LEG-01).

    Status files are raw log excerpts; they are never copied
    byte-for-byte into the public details tree.
    """
    target.parent.mkdir(parents=True, exist_ok=True)
    if source is not None and source.is_file():
        text = source.read_text(encoding="utf-8", errors="replace")
        target.write_text(redact_secrets(text), encoding="utf-8")
    else:
        target.write_text(redact_secrets(fallback), encoding="utf-8")


def _matching_status_file(
    root: Path, app: str, source: str, suffix: str
) -> Path | None:
    candidates = (
        sorted(root.rglob(f"{app}-{source}-{suffix}.txt")) if root.exists() else []
    )
    return candidates[0] if candidates else None


def _render_patch_page(app: str, report: dict, config: list[dict]) -> str:
    default_source = str(report.get("source") or "")
    applied = [str(name) for name in report.get("applied_patches", [])]
    gboard_extra = _gboard_supplemental_selections(config)
    metadata_cache: dict[str, dict[str, dict]] = {}
    lines = [
        f"# {_label_app(app)} — 適用パッチ",
        "",
        "この一覧は設定値ではなく、ビルド時にCLIが `Applied:` と報告した結果を基準にしています。",
        "",
        f"**適用パッチ数:** {len(applied)}",
        "",
        "| Patch | Patch source | Source tag | Description |",
        "| --- | --- | --- | --- |",
    ]
    for patch in applied:
        source = _patch_source_for(app, default_source, patch, gboard_extra)
        metadata_cache.setdefault(source, _patch_entries(source))
        entry = metadata_cache[source].get(patch.casefold())
        url = _source_url(source)
        source_cell = (
            f"[{_label_source(source)}]({url})" if url else _label_source(source)
        )
        lines.append(
            f"| `{_safe(patch)}` | {source_cell} | `{_safe(_source_tag(source))}` | {_safe(_description(entry))} |"
        )
    excluded = report.get("feature_failures") or report.get("excluded_patches") or []
    if excluded:
        lines.extend(["", "## 未適用・除外", ""])
        for item in excluded:
            if isinstance(item, dict):
                lines.append(
                    f"- `{_safe(item.get('name'))}` — {_safe(item.get('reason'))}"
                )
    return "\n".join(lines) + "\n"


def _render_origin_page(app: str, origin: dict | None) -> str:
    lines = [f"# {_label_app(app)} — APK取得元", ""]
    if not origin:
        lines.append("このReleaseではAPKの入手元情報を取得できませんでした。")
        return "\n".join(lines) + "\n"
    cached = bool(origin.get("cached"))
    lines.extend(
        [
            f"- **Version:** `{_safe(origin.get('version'))}`",
            f"- **Architecture:** `{_safe(origin.get('architecture'))}`",
            f"- **取得経路:** {'GitHub Base APK Cache から復元' if cached else 'Providerから直接取得'}",
            f"- **元Provider:** `{_safe(origin.get('provider_label') or origin.get('provider'))}`",
        ]
    )
    provider_url = str(origin.get("provider_url") or "")
    origin_url = str(origin.get("origin_url") or "")
    if provider_url:
        lines.append(f"- **Provider:** [公式/配布ページ]({provider_url})")
    if origin_url:
        lines.append(f"- **元リンク:** [取得元を開く]({origin_url})")
    language = str(origin.get("japanese_resources") or "unverified")
    detail = _safe(origin.get("japanese_resources_detail"))
    if language == "present":
        lines.append("- **日本語リソース:** 確認済み")
    elif language == "absent":
        lines.append(
            f"- **日本語リソース:** 未検出。日本語非対応の可能性があります（{detail}）"
        )
    else:
        lines.append(f"- **日本語リソース:** 検証できず（{detail}）")
    if cached:
        lines.append(f"- **Cache tag:** `{_safe(origin.get('cache_tag'))}`")
        if origin.get("legacy_cache_origin_unknown"):
            lines.extend(
                [
                    "",
                    "> このAPKはorigin sidecar導入前の旧キャッシュです。元Providerを復元できないため、キャッシュ由来であることだけを表示しています。",
                ]
            )
    return "\n".join(lines) + "\n"


def _vt_verdict_display(item: dict) -> str:
    """Per-file verdict text for release-details pages (RC7-01).

    A tolerated low-confidence detection renders as its distinct
    state, never as plain "Clean" — the row already shows
    Malicious: 1, and the verdict column must agree with it.
    """
    verdict = str(item.get("verdict") or "")
    if verdict == TOLERATED_VERDICT:
        engines = tolerated_engines(
            item.get("engines") if isinstance(item.get("engines"), dict) else {}
        )
        names = ", ".join(engines) if engines else "low-confidence engine"
        return f"Clean — 1 low-confidence detection tolerated ({names})"
    if verdict == "clean":
        return "Clean"
    return verdict or "unknown"


def _render_vt_page(app: str, results: list[dict], vt: dict | None = None) -> str:
    # NOTE (R7-C + U4): vt is accepted for call compatibility —
    # RC7-01 callers pass the raw VT payload — but the telemetry
    # section moved to the developer page (U4), so vt is unused
    # in this body.
    lines = [
        f"# {_label_app(app)} — VirusTotal",
        "",
        "**対象:** パッチ適用前に取得したBase APK（配布元から取得/キャッシュ復元した原本）",
        "",
    ]
    if not results:
        lines.append("このアプリに対応するVirusTotal結果を見つけられませんでした。")
        return "\n".join(lines) + "\n"
    all_clean = all(str(item.get("verdict")) == "clean" for item in results)
    all_passing = all(
        is_passing_verdict(str(item.get("verdict"))) for item in results
    )
    if all_clean:
        summary = "✅ Clean"
    elif all_passing:
        tolerated = sorted(
            {
                engine
                for item in results
                for engine in tolerated_engines(
                    item.get("engines")
                    if isinstance(item.get("engines"), dict)
                    else {}
                )
            }
        )
        names = ", ".join(tolerated) if tolerated else "low-confidence engine"
        summary = f"✅ Clean — 1 low-confidence detection tolerated ({names})"
    else:
        summary = "⚠️ Review required"
    lines.extend(
        [
            f"- **結果:** {summary}",
            f"- **スキャン対象:** {len(results)} file(s)",
            "",
            "| File | SHA-256 | Malicious | Suspicious | Verdict | Method | VirusTotal |",
            "| --- | --- | ---: | ---: | --- | --- | --- |",
        ]
    )
    for item in results:
        permalink = str(item.get("permalink") or "")
        vt_link = f"[Open]({permalink})" if permalink else "-"
        lines.append(
            f"| `{_safe(item.get('file'))}` | `{_safe(item.get('sha256'))}` | "
            f"{int(item.get('malicious') or 0)} | {int(item.get('suspicious') or 0)} | "
            f"{_safe(_vt_verdict_display(item))} | "
            f"`{_safe(item.get('method'))}` | {vt_link} |"
        )
        engines = item.get("engines") or {}
        detected = (
            [
                (name, detail)
                for name, detail in engines.items()
                if isinstance(detail, dict)
                and detail.get("category") in {"malicious", "suspicious"}
            ]
            if isinstance(engines, dict)
            else []
        )
        if detected:
            lines.extend(["", f"### {_safe(item.get('file'))} detections", ""])
            for name, detail in sorted(detected):
                lines.append(
                    f"- **{_safe(name)}**: `{_safe(detail.get('category'))}` — {_safe(detail.get('result'))}"
                )
    return "\n".join(lines) + "\n"


def _render_build_page(app: str, report: dict, run_url: str) -> str:
    source = str(report.get("source") or "")
    required = report.get("required_patches_satisfied")
    if required is True:
        required_text = "すべて適用済み"
    elif required is False:
        required_text = "一部未適用"
    else:
        required_text = "未確認"
    lines = [
        f"# {_label_app(app)} — ビルド詳細",
        "",
        f"- **Status:** `{_safe(report.get('lifecycle_status') or report.get('status'))}`",
        f"- **Version:** `{_safe(report.get('version'))}`",
        f"- **Patch source:** {_source_display(app, source)}",
        f"- **Applying count:** `{_safe(report.get('applying_count'))}`",
        f"- **Applied count:** `{len(report.get('applied_patches') or [])}`",
        f"- **必須パッチ:** {required_text}",
    ]
    if app == "mi-fitness":
        lines.extend(
            [
                "",
                "## Mi Fitness 2-source integration",
                "",
                "1つのAPKに **callMeBeyonder + d3vv3** の2ソースを統合しています（競合確認済み: 9パッチ、名前・対象の重なりなし）。",
                "両ソースとも明示allowlistだけを有効化します。",
            ]
        )
    if app == "gboard" and source == "jason":
        lines.extend(
            [
                "",
                "## Gboard 6-source integration",
                "",
                "1つのAPKに **Jason + Adobo + Morning-Entree + Rambler Enhancements + GboardTweaks + Encarnian** の6ソースを統合しています。",
                "補助5ソースは明示allowlistだけを有効化し、Jasonと重複する機能はJason側を優先して抑止します。",
                "Release details公開前に、補助ソースの有効パッチが実際に `Applied:` と報告されたことも検証します。",
            ]
        )
    if app == "gboard" and source == "panta":
        lines.extend(
            [
                "",
                "## Panta Japanese data",
                "",
                "Mozkey辞書（mozc.data、約19MB）と任意のZenzモデル（約74MB）はAPKに同梱されません。初回はPanta設定の「日本語入力」→「データ管理（辞書・AIモデル）」からGitHub Releases経由でダウンロード（SHA-256検証付き）するか、ローカルファイルを取り込んでください。辞書未導入時はGboard標準の日本語エンジンで動作します。",
            ]
        )
    if run_url:
        lines.extend(["", f"[GitHub Actions run を開く]({run_url})"])
    return "\n".join(lines) + "\n"


def _render_developer_index(
    app: str, run_url: str, telemetry: dict | None = None
) -> str:
    lines = [
        f"# {_label_app(app)} — Developer diagnostics",
        "",
        "通常利用者向けページから分離した、生のメタデータと診断用抜粋です。",
        "",
        "- [build-report.json](build-report.json)",
        "- [build-status.txt](build-status.txt)",
        "- [download-status.txt](download-status.txt)",
        "- [virustotal.json](virustotal.json)",
    ]
    if run_url:
        lines.extend(
            [
                "",
                f"- [GitHub Actions run（完全なjob logはこちら）]({run_url})",
                "",
                "> リポジトリには診断用メタデータ/サニタイズ済みstatus抜粋だけを蓄積し、完全なActionsログはGitHub Actions側で確認します。",
            ]
        )
    # Scanner telemetry used to sit on the user-facing scan page; it is
    # pipeline internals, so it lives here with the other diagnostics
    # (E7-U4).  The values are unchanged — only the page moved.
    if isinstance(telemetry, dict):
        lines.extend(
            [
                "",
                "## Scanner telemetry (developer)",
                "",
                f"- Persistent cache hits: `{_safe(telemetry.get('cache_hits'))}`",
                f"- New hashes: `{_safe(telemetry.get('new_hashes'))}`",
                f"- Analyses started: `{_safe(telemetry.get('analyses_started'))}`",
            ]
        )
    return "\n".join(lines) + "\n"


def _render_variant_index(
    app: str,
    report: dict,
    origin: dict | None,
    vt_results: list[dict],
) -> str:
    source = str(report.get("source") or "")
    cached = bool(origin and origin.get("cached"))
    vt_all_clean = bool(vt_results) and all(
        str(item.get("verdict")) == "clean" for item in vt_results
    )
    origin_label = _safe(
        (origin or {}).get("provider_label") or (origin or {}).get("provider")
    )
    origin_cell = (
        f"{origin_label}（保存済みのAPKを再利用）" if cached else origin_label
    )
    vt_all_passing = bool(vt_results) and all(
        is_passing_verdict(str(item.get("verdict"))) for item in vt_results
    )
    if vt_all_clean:
        vt_line = "✅ Clean"
    elif vt_all_passing:
        tolerated = sorted(
            {
                engine
                for item in vt_results
                for engine in tolerated_engines(
                    item.get("engines")
                    if isinstance(item.get("engines"), dict)
                    else {}
                )
            }
        )
        names = ", ".join(tolerated) if tolerated else "low-confidence engine"
        vt_line = f"✅ Clean — 1 low-confidence detection tolerated ({names})"
    else:
        vt_line = "詳細を確認"
    return "\n".join(
        [
            f"# {_label_app(app)} — {_source_display(app, source)}",
            "",
            f"- **Version:** `{_safe(report.get('version'))}`",
            f"- **Applied patches:** {len(report.get('applied_patches') or [])}",
            f"- **入手元:** {origin_cell}",
            f"- **VirusTotal:** {vt_line}",
            "",
            "## Details",
            "",
            "- [適用パッチとパッチ説明](patches.md)",
            "- [APK取得元・キャッシュ由来](apk-source.md)",
            "- [VirusTotal詳細](virustotal.md)",
            "- [ビルド詳細](build.md)",
            "- [開発者向け診断・ログ](developer/README.md)",
            "",
            "[← App index](../../README.md)",
        ]
    ) + "\n"


def _render_app_index(
    app: str,
    variants: list[dict],
    previous: dict[tuple[str, str], str] | None = None,
    provider_info: dict | None = None,
) -> str:
    previous = previous or {}
    lines = [
        f"# {_label_app(app)}",
        "",
        "このReleaseに含まれるビルド構成を選んでください。",
        "",
        f"**構成数:** {len(variants)}",
        "",
        "| Patch source / variant | Version | 前回 | Applied patches |",
        "| --- | --- | --- | ---: |",
    ]
    for report in variants:
        source = str(report.get("source") or "")
        old = previous.get((app, source))
        old_cell = f"`{_safe(old)}`" if old else "—"
        lines.append(
            f"| [{_source_display(app, source)}](variants/{source}/README.md) | "
            f"`{_safe(report.get('version'))}` | {old_cell} | "
            f"{len(report.get('applied_patches') or [])} |"
        )
    if provider_info:
        # HQ-PORD (さき 15:29): same provider-order visibility as the
        # status page, only where health data is present.
        from scripts.generate_app_status_md import format_provider_info

        lines.extend(
            [
                "",
                "## 取得元の順位",
                "",
                f"- {format_provider_info(provider_info, 'ja')}",
            ]
        )
    lines.extend(["", "[← Release index](../../README.md)"])
    return "\n".join(lines) + "\n"


def _write_variant(
    app: str,
    report: dict,
    origins: list[dict],
    vt: dict,
    config: list[dict],
    apps_dir: Path,
    build_results: Path,
    download_results: Path,
    run_url: str,
    preserved_origin_page: str | None = None,
) -> None:
    source = str(report.get("source") or "")
    origin = _find_origin(origins, app, source)
    vt_results = _find_vt(vt, app, source)
    variant_dir = apps_dir / app / "variants" / source
    dev_dir = variant_dir / "developer"
    dev_dir.mkdir(parents=True, exist_ok=True)

    (variant_dir / "README.md").write_text(
        _render_variant_index(app, report, origin, vt_results), encoding="utf-8"
    )
    (variant_dir / "patches.md").write_text(
        _render_patch_page(app, report, config), encoding="utf-8"
    )
    if origin is None and preserved_origin_page is not None:
        # HQ-L-32: never erase correct archived provenance with an
        # "unavailable" overwrite on rebuild.
        (variant_dir / "apk-source.md").write_text(
            redact_secrets(preserved_origin_page), encoding="utf-8"
        )
    else:
        (variant_dir / "apk-source.md").write_text(
            _render_origin_page(app, origin), encoding="utf-8"
        )
    (variant_dir / "virustotal.md").write_text(
        _render_vt_page(app, vt_results), encoding="utf-8"
    )
    (variant_dir / "build.md").write_text(
        _render_build_page(app, report, run_url), encoding="utf-8"
    )
    telemetry = vt.get("telemetry") if isinstance(vt, dict) else None
    (dev_dir / "README.md").write_text(
        _render_developer_index(
            app,
            run_url,
            telemetry if isinstance(telemetry, dict) else None,
        ),
        encoding="utf-8",
    )
    clean_report = {key: value for key, value in report.items() if key != "_path"}
    (dev_dir / "build-report.json").write_text(
        redact_secrets(json.dumps(clean_report, ensure_ascii=False, indent=2) + "\n"),
        encoding="utf-8",
    )
    (dev_dir / "virustotal.json").write_text(
        redact_secrets(
            json.dumps({"results": vt_results}, ensure_ascii=False, indent=2) + "\n"
        ),
        encoding="utf-8",
    )
    _copy_or_text(
        _matching_status_file(build_results, app, source, "build"),
        dev_dir / "build-status.txt",
        "Build status artifact was not available.\n",
    )
    _copy_or_text(
        _matching_status_file(download_results, app, source, "download"),
        dev_dir / "download-status.txt",
        "Download status artifact was not available.\n",
    )


# Parentheses are part of real version strings (mega
# "16.12(262370820)(dcdf0a7f27)", nova-launcher "88600 (8.8.6)");
# brackets/backticks stay rejected so a status value can never
# become a Markdown link or code span in the notes.
_BELOW_MAXIMUM_VERSION_RE = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9.+_\- ()]{0,63}$"
)


def _below_maximum_lines(
    download_results: Path, by_app: dict[str, list[dict]]
) -> list[str]:
    """Release-notes section for cache-first below-maximum legs.

    The download leg records ``below_compatible_maximum`` /
    ``compatible_maximum`` in its download-status file when the
    bundle-compatible maximum could not be obtained and an older
    cached version was published instead (cache-first hybrid).
    That fact must reach the release notes themselves, not only
    the developer status page (2026-12-26 anddea YouTube
    21.13.164 < 21.45.90 shipped with no note).  Incomplete or
    malformed fields are warned about and omitted -- never
    guessed -- and version strings are validated before they are
    rendered into Markdown.
    """
    rows: list[tuple[str, str, str, str]] = []
    seen: set[tuple[str, str]] = set()
    for app in sorted(by_app, key=lambda value: _label_app(value).casefold()):
        for report in by_app[app]:
            source = str(report.get("source") or "")
            if (app, source) in seen:
                continue
            status = _matching_status_file(
                download_results, app, source, "download"
            )
            if status is None:
                continue
            fields = dict(
                line.split("=", 1)
                for line in status.read_text(
                    encoding="utf-8", errors="replace"
                ).splitlines()
                if "=" in line
            )
            published = fields.get("below_compatible_maximum", "").strip()
            maximum = fields.get("compatible_maximum", "").strip()
            if not published and not maximum:
                continue
            if (
                not published
                or not maximum
                or not _BELOW_MAXIMUM_VERSION_RE.match(published)
                or not _BELOW_MAXIMUM_VERSION_RE.match(maximum)
            ):
                print(
                    "::warning::below-maximum fields incomplete or "
                    f"malformed for {app}/{source}; note omitted"
                )
                continue
            # Only an emitted row deduplicates: a duplicate report
            # whose status file is missing/malformed must not hide
            # a later report that carries both fields.
            seen.add((app, source))
            rows.append((app, source, published, maximum))
    if not rows:
        return []
    lines = [
        "",
        "## Published below the compatible maximum / "
        "互換上限未満で公開",
        "",
    ]
    for app, source, published, maximum in rows:
        lines.append(
            f"- {_label_app(app)} ({_source_display(app, source)}): "
            f"published {published}, below the bundle-compatible "
            f"maximum {maximum} (the maximum could not be obtained, "
            "so the older cached version was published)"
            f"（互換上限{maximum}未満の{published}を公開。"
            "上限版を取得できなかったため旧キャッシュ版です）"
        )
    return lines


def _exclusion_notes_lines(exclusions: list[dict]) -> list[str]:
    lines = [
        "",
        "## Excluded by VirusTotal scan",
        "",
        "The apps below were built successfully but withheld from this "
        "release because the VirusTotal scan of the base APK did not "
        "return a passing verdict. Patched APKs are not re-inspected.",
        "",
        "| App | Patch source | Verdict | Malicious | Suspicious | VirusTotal |",
        "| --- | --- | --- | ---: | ---: | --- |",
    ]
    for item in exclusions:
        app = str(item.get("app_name") or "")
        source = str(item.get("source") or "")
        permalinks = item.get("permalinks") or []
        permalink = str(permalinks[0]) if permalinks else ""
        vt_link = f"[Open]({permalink})" if permalink else "-"
        lines.append(
            f"| {_label_app(app)} | {_source_display(app, source)} | "
            f"`{_safe(item.get('verdict'))}` | "
            f"{int(item.get('malicious') or 0)} | "
            f"{int(item.get('suspicious') or 0)} | {vt_link} |"
        )
    return lines


def _not_included_lines(
    failed_legs: list[dict], reconcile_exclusions: list[dict]
) -> list[str]:
    """Name legs that are not in this release (PDCA P-26)."""
    lines: list[str] = []
    if reconcile_exclusions:
        lines.extend(
            [
                "",
                "## Excluded during release reconciliation",
                "",
                "The apps below were removed while reconciling the "
                "draft against the actual release assets, so they are "
                "not part of this release.",
                "",
                "| App | Patch source | Reason |",
                "| --- | --- | --- |",
            ]
        )
        for item in sorted(
            reconcile_exclusions,
            key=lambda item: (
                _label_app(str(item.get("app_name") or "")).casefold(),
                str(item.get("source") or ""),
            ),
        ):
            app = str(item.get("app_name") or "")
            source = str(item.get("source") or "")
            lines.append(
                f"| {_label_app(app)} | {_source_display(app, source)} | "
                f"{_safe(item.get('reason') or 'asset reconciliation')} |"
            )
    if failed_legs:
        lines.extend(
            [
                "",
                "## Not included in this release",
                "",
                "The builds below did not succeed, so they are not "
                "part of this release.",
                "",
                "| App | Patch source | Status |",
                "| --- | --- | --- |",
            ]
        )
        seen: set[tuple[str, str]] = set()
        for report in sorted(
            failed_legs,
            key=lambda report: (
                _label_app(str(report.get("app_name") or "")).casefold(),
                str(report.get("source") or ""),
            ),
        ):
            app = str(report.get("app_name") or "")
            source = str(report.get("source") or "")
            if (app, source) in seen:
                continue
            seen.add((app, source))
            lines.append(
                f"| {_label_app(app)} | {_source_display(app, source)} | "
                f"`{_safe(report.get('status'))}` |"
            )
    return lines


_TAG_RE = re.compile(r"^\d{4}\.\d{2}\.\d{2}\.\d{4}$")


def _previous_versions(output_root: Path, tag: str) -> dict[tuple[str, str], str]:
    """Versions shipped by the newest earlier release (W3-02).

    Reads the previous release's archived per-variant
    ``developer/build-report.json`` files under ``output_root``.
    Tags are minute-granular timestamps, so lexicographic order is
    chronological.  Returns ``{(app, source): version}``; empty when
    there is no earlier release in the archive.
    """
    if not output_root.is_dir():
        return {}
    earlier = sorted(
        entry.name
        for entry in output_root.iterdir()
        if entry.is_dir() and _TAG_RE.match(entry.name) and entry.name < tag
    )
    if not earlier:
        return {}
    previous_dir = output_root / earlier[-1]
    versions: dict[tuple[str, str], str] = {}
    apps_dir = previous_dir / "apps"
    if not apps_dir.is_dir():
        return versions
    for report_path in sorted(apps_dir.glob("*/variants/*/developer/build-report.json")):
        try:
            report = json.loads(report_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(report, dict):
            continue
        app = str(report.get("app_name") or "")
        source = str(report.get("source") or "")
        version = str(report.get("version") or "")
        if app and source and version:
            versions[(app, source)] = version
    return versions


def _version_transition(
    variants: list[dict], previous: dict[tuple[str, str], str]
) -> str:
    """``prev -> cur`` cell content for one app's variants (W3-02).

    Falls back to the plain current version when the app/variant
    has no previous release or the version did not change.
    """
    parts: list[str] = []
    for report in variants:
        key = (
            str(report.get("app_name") or ""),
            str(report.get("source") or ""),
        )
        current = f"`{_safe(report.get('version'))}`"
        old = previous.get(key)
        if old and old != str(report.get("version") or ""):
            parts.append(f"`{_safe(old)}` → {current}")
        else:
            parts.append(current)
    return ", ".join(dict.fromkeys(parts))


def _reconcile_included_with_assets(
    reports: list[dict], args: argparse.Namespace
) -> None:
    """Reconcile the "included" set with actual release assets (HQ-M-45).

    When the shipped-asset directory and/or SHA256SUMS.txt are
    present (the primary publish path), they must agree with each
    other and with the ``output_apks`` recorded by the included
    reports.  Any disagreement fails generation instead of letting
    the details claim a set that was not actually shipped.  When
    neither is present (e.g. the archive rebuild path, which has no
    local assets), there is nothing to reconcile against.
    """
    assets_dir = getattr(args, "release_assets", Path("release-apks"))
    sums_path = getattr(args, "sha256sums", Path("SHA256SUMS.txt"))
    asset_names: set[str] | None = None
    if assets_dir is not None and Path(assets_dir).is_dir():
        asset_names = {
            path.name for path in Path(assets_dir).rglob("*.apk")
        }
    sums_names: set[str] | None = None
    if sums_path is not None and Path(sums_path).is_file():
        sums_names = set()
        for line in Path(sums_path).read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            parts = line.split()
            if len(parts) != 2:
                raise ValueError(f"malformed SHA256SUMS line: {line!r}")
            sums_names.add(Path(parts[1]).name)
    if asset_names is None and sums_names is None:
        return
    if asset_names is not None and sums_names is not None and asset_names != sums_names:
        raise ValueError(
            "release assets and SHA256SUMS disagree: "
            f"assets-only={sorted(asset_names - sums_names)}, "
            f"sums-only={sorted(sums_names - asset_names)}"
        )
    actual = asset_names if asset_names is not None else sums_names
    recorded: set[str] = set()
    attributable = 0
    for report in reports:
        outputs = report.get("output_apks") or []
        if outputs:
            attributable += 1
            recorded.update(Path(str(name)).name for name in outputs)
    if attributable and recorded != actual:
        raise ValueError(
            "included reports do not reconcile with actual release assets: "
            f"recorded-only={sorted(recorded - (actual or set()))}, "
            f"assets-only={sorted((actual or set()) - recorded)}"
        )


def _preserved_provenance(release_dir: Path) -> dict[tuple[str, str], str]:
    """Snapshot existing apk-source pages before a rebuild (HQ-L-32).

    A rebuild restores build reports from the committed archive but
    may have no origin records; without this snapshot the regenerated
    page would overwrite correct provenance with the "unavailable"
    text.  Pages that already say unavailable are not preserved.
    """
    preserved: dict[tuple[str, str], str] = {}
    apps_dir = release_dir / "apps"
    if not apps_dir.is_dir():
        return preserved
    for page in sorted(apps_dir.glob("*/variants/*/apk-source.md")):
        try:
            text = page.read_text(encoding="utf-8")
        except OSError:
            continue
        if "取得できませんでした" in text:
            continue
        app = page.parent.parent.parent.name
        source = page.parent.name
        preserved[(app, source)] = text
    return preserved


def generate(args: argparse.Namespace) -> tuple[Path, Path]:
    if not args.tag:
        raise ValueError("release tag is required")

    exclusions_path = getattr(args, "virustotal_exclusions", None)
    exclusions = (
        virustotal_gate.load_exclusions(exclusions_path, expected_tag=args.tag)
        if exclusions_path
        else []
    )
    excluded_keys = {
        (str(item.get("app_name") or ""), str(item.get("source") or ""))
        for item in exclusions
    }
    # PDCA P-26: legs dropped by create-release reconciliation and
    # legs whose build did not succeed must be named in the notes,
    # not silently absent (resume publishes under-reported them).
    reconcile_exclusions = _reconcile_exclusion_records(
        getattr(args, "reconcile_exclusions", None), expected_tag=args.tag
    )
    reconcile_keys = {
        (str(item.get("app_name") or ""), str(item.get("source") or ""))
        for item in reconcile_exclusions
    }

    all_reports = _load_reports(args.build_results)
    reports = [
        report
        for report in all_reports
        if report.get("status") == "success"
        and (
            str(report.get("app_name") or ""),
            str(report.get("source") or ""),
        )
        not in excluded_keys | reconcile_keys
    ]
    included_keys = {
        (str(report.get("app_name") or ""), str(report.get("source") or ""))
        for report in reports
    }
    failed_legs = [
        report
        for report in all_reports
        if report.get("status") != "success"
        and (
            str(report.get("app_name") or ""),
            str(report.get("source") or ""),
        )
        not in included_keys | excluded_keys | reconcile_keys
    ]
    # HQ-M-46: run the same release-details validation in the
    # primary generation path that the manual rebuild path runs --
    # a supplemental Gboard patch must not silently disappear while
    # the pages still claim the three-source integration.
    from scripts import validate_release_details as _validator

    _validator.BUILD_ROOT = args.build_results
    _validator.PATCH_CONFIG = Path("my-patch-config.json")
    _validator.validate()

    _reconcile_included_with_assets(reports, args)

    origins = _load_origins(args.base_inputs)
    vt = _load_vt(args.virustotal)
    config = _load_patch_config()

    by_app: dict[str, list[dict]] = defaultdict(list)
    for report in reports:
        by_app[str(report.get("app_name"))].append(report)
    for variants in by_app.values():
        variants.sort(key=lambda report: str(report.get("source") or ""))

    previous_versions = _previous_versions(args.output_root, args.tag)

    release_dir = args.output_root / args.tag
    apps_dir = release_dir / "apps"
    # The output tree is fully derived from the inputs; start from a
    # clean directory so a rebuild can never leave stale variant pages
    # (or a stale exclusions file) behind for variants that are no
    # longer part of the release.
    preserved_provenance = _preserved_provenance(release_dir)
    shutil.rmtree(release_dir, ignore_errors=True)
    release_dir.mkdir(parents=True, exist_ok=True)

    # HQ-PORD: per-app provider-order info from the persisted
    # health state, when that file is present next to the repo root.
    provider_info_by_app: dict[str, dict] = {}
    try:
        from scripts.generate_app_status_md import (
            build_provider_info,
            load_provider_health,
        )

        health_path = Path(__file__).resolve().parent.parent / "provider-health-state.json"
        if health_path.is_file():
            health = load_provider_health(health_path)
            provider_info_by_app = build_provider_info(sorted(by_app), health)
            # Only apps with recorded basis get the block.
            provider_info_by_app = {
                app: info
                for app, info in provider_info_by_app.items()
                if info.get("basis")
            }
    except Exception as error:  # visible, not silently dropped (D-03)
        print(f"::warning::provider order unavailable: {error}")
        provider_info_by_app = {}

    variant_count = 0
    for app in sorted(by_app, key=lambda value: _label_app(value).casefold()):
        variants = by_app[app]
        app_dir = apps_dir / app
        app_dir.mkdir(parents=True, exist_ok=True)
        (app_dir / "README.md").write_text(
            _render_app_index(
                app, variants, previous_versions, provider_info_by_app.get(app)
            ),
            encoding="utf-8",
        )
        for report in variants:
            _write_variant(
                app,
                report,
                origins,
                vt,
                config,
                apps_dir,
                args.build_results,
                args.download_results,
                args.run_url,
                preserved_provenance.get((app, str(report.get("source") or ""))),
            )
            variant_count += 1

    index_lines = [
        f"# Release details — {args.tag}",
        "",
        f"- **収録アプリ数:** {len(by_app)}",
        f"- **ビルド構成数:** {variant_count}",
        f"- **Generated:** {datetime.now(timezone.utc).isoformat(timespec='seconds')}",
    ]
    if args.run_url:
        index_lines.append(f"- **Build:** [GitHub Actions run]({args.run_url})")
    index_lines.extend(
        [
            "",
            "| App | Variants | Versions | Patch sources |",
            "| --- | ---: | --- | --- |",
        ]
    )
    for app in sorted(by_app, key=lambda value: _label_app(value).casefold()):
        variants = by_app[app]
        versions = _version_transition(variants, previous_versions)
        sources = ", ".join(
            _source_display(app, str(report.get("source") or ""))
            for report in variants
        )
        index_lines.append(
            f"| [{_label_app(app)}](apps/{app}/README.md) | {len(variants)} | {versions} | {_safe(sources)} |"
        )
    if exclusions:
        (release_dir / "virustotal-exclusions.json").write_text(
            json.dumps(
                {
                    "version": virustotal_gate.EXCLUSIONS_VERSION,
                    "release_tag": args.tag,
                    "exclusions": exclusions,
                },
                ensure_ascii=False,
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        index_lines.extend(
            [
                "",
                "## VirusTotal により除外されたアプリ",
                "",
                "以下のアプリはビルドに成功しましたが、ベースAPKのVirusTotalスキャンで合格判定（clean / clean-tolerated）が得られなかったため、このReleaseには含まれていません。パッチ適用後のAPKは再検査しません。",
                "",
                "| App | Patch source | Verdict | Malicious | Suspicious |",
                "| --- | --- | --- | ---: | ---: |",
            ]
        )
        for item in exclusions:
            app = str(item.get("app_name") or "")
            source = str(item.get("source") or "")
            index_lines.append(
                f"| {_label_app(app)} | {_source_display(app, source)} | "
                f"`{_safe(item.get('verdict'))}` | "
                f"{int(item.get('malicious') or 0)} | "
                f"{int(item.get('suspicious') or 0)} |"
            )
    index_lines.extend(_not_included_lines(failed_legs, reconcile_exclusions))
    (release_dir / "README.md").write_text(
        "\n".join(index_lines) + "\n", encoding="utf-8"
    )

    release_index_url = _repo_url(
        args.repository, f"release-details/{args.tag}/README.md"
    )
    notes = [
        "## Included apps",
        "",
        f"**Included apps: {len(by_app)}**",
        "",
        "| App | Version(s) | Patch source(s) |",
        "| --- | --- | --- |",
    ]
    for app in sorted(by_app, key=lambda value: _label_app(value).casefold()):
        variants = by_app[app]
        versions = _version_transition(variants, previous_versions)
        sources = ", ".join(
            _source_display(app, str(report.get("source") or ""))
            for report in variants
        )
        app_url = _repo_url(
            args.repository,
            f"release-details/{args.tag}/apps/{app}/README.md",
        )
        notes.append(
            f"| [{_label_app(app)}]({app_url}) | {versions} | {_safe(sources)} |"
        )
    notes.extend(_below_maximum_lines(args.download_results, by_app))
    if any(
        str(report.get("source") or "") == "revanced-anddea"
        for variants in by_app.values()
        for report in variants
    ):
        notes.extend([
            "",
            "> **Anddea legs moved to the Reseam patcher** "
            "(upstream v5 bundles are `.reseam`). The signing key "
            "is unchanged (re-signed with the same public keystore), "
            "so RVA / RVA Music update in place; no reinstall is "
            "needed. Settings backups: old `.txt` backups are still "
            "accepted, new backups are `.json`.",
            "> Anddea版はReseamパッチャーへ移行しました。署名鍵は"
            "従来と同じため上書き更新できます（再インストール不要）。"
            "設定バックアップは旧.txtも読み込め、新形式は.jsonです。",
        ])
    # Per-app verdicts (E7-U5): each shipped variant gets one
    # verdict line from the base-APK scan, with a link to its
    # virustotal.md.  Patched APKs are not VirusTotal-inspected.
    verdict_pairs = [
        (app, str(report.get("source") or ""))
        for app in sorted(by_app, key=lambda value: _label_app(value).casefold())
        for report in by_app[app]
    ]
    notes.extend(
        _vt_verdict_lines(
            verdict_pairs,
            tag=args.tag,
            repository=args.repository,
            base_payload=vt,
        )
    )
    if exclusions:
        notes.extend(_exclusion_notes_lines(exclusions))
    notes.extend(_not_included_lines(failed_legs, reconcile_exclusions))
    notes.extend(["", f"[Release details]({release_index_url})"])
    args.release_notes.write_text("\n".join(notes) + "\n", encoding="utf-8")
    return release_dir, args.release_notes


def main() -> None:
    args = _args()
    release_dir, notes = generate(args)
    print(f"Release details generated: {release_dir}")
    print(f"Release notes generated: {notes}")


if __name__ == "__main__":
    main()
