"""Verify the download-link catalogs against the real release history.

Stage D of the links/Obtainium audit (2026-12-09): until now nothing
checked the generated catalogs after generation — the refresh paths
transcribed API URLs unverified and committed any diff.  This script
closes that gap inside the workflow (the repository is private, so an
external liveness check cannot distinguish a dead link from the auth
wall):

- Drift: the Direct (EN/JA), Obtainium Markdown and bulk-import JSON
  catalogs must equal a fresh regeneration from the release history
  and the patch configuration.  With ``--repair`` the regenerated
  files are written back (the workflow commits them); without it,
  drift is reported as a problem.
- Liveness (HQ-H-01): every release-asset URL the direct-download
  catalog points at is actually requested (HTTP HEAD, GET fallback)
  through the tree's HTTP helper.  A URL that does not answer with a
  success/redirect status is reported as ``[dead]`` — distinctly from
  ``[drift]`` — because a catalog entry whose target release tag was
  never published is dead by construction, and name/drift checks
  alone can never see that.
- Simulation: every Obtainium entry's APK filter is applied to the
  asset names of the plausible target releases (HQ-M-58: stable,
  recent releases — not the whole history, whose unattributable old
  assets made a permanently unclosable false positive, and whose
  ancient assets let dead entries pass).  An entry matching nothing,
  or matching another target's APKs, is a problem regeneration
  cannot fix.
- Coverage: APK assets in the newest release that the direct-download
  generator cannot place (its ``_unmatched`` set) are problems, so a
  built app can never again vanish from the catalog silently.
  Prereleases are excluded from the coverage basis by default
  (HQ-L-47): a prerelease-only asset must not certify a link that
  stable users cannot use.

Exit code is 0 when everything is consistent (after repair, if
requested) and 2 when problems remain; the optional ``--report``
file lists them for the workflow to attach to an issue.  Any
unexpected crash is also surfaced as code 2 with a written report
(HQ-H-39): the workflow only files/fails on code 2, so an unhandled
exit-1 would otherwise turn the job green in complete silence.
Problem text echoed to the log is redacted first (HQ-L-45), and the
report carries a stable content fingerprint so issue dedup/close can
key on more than the title prefix (HQ-L-46).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import tempfile
import urllib.error
import urllib.request
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from scripts.generate_direct_download_md import (
    configured_target_order,
    configured_targets,
    newest_assets,
    parse_asset,
    render as render_direct,
    _flatten_releases,
)
from scripts.generate_obtainium_md import (
    IMPORT_DIR,
    IMPORT_FILE,
    _entry_filter,
    _filter_target,
    parse_catalog,
    render as render_obtainium,
    render_import_files,
)

DIRECT_EN = Path("Morphe-AutoBuilds-Direct-Download.md")
DIRECT_JA = Path("Morphe-AutoBuilds-Direct-Download.ja.md")
OBTAINIUM_MD = Path("Morphe-AutoBuilds-Obtainium.md")
CONFIG = Path("my-patch-config.json")
SOURCES = Path("sources")

# HQ-M-58: simulation/coverage look at releases published within this
# window of the newest stable release (plus the newest itself).
PLAUSIBLE_WINDOW_DAYS = 370

# C3 (2026-12-27): configured targets with no published APK are not
# silently dropped from every catalog.  They are reported as pending
# with a reason and a deadline: 7 days from the date the target was
# added to the configuration (recorded here when the leg is added;
# an unpublished target with no record is a problem immediately, so
# registering the pending state is never optional).  Skipped legs
# use their config review_after date as the deadline instead.
# Past the deadline the pending entry escalates to a problem.
PENDING_DEADLINE_DAYS = 7
PENDING_TARGETS: dict[tuple[str, str], tuple[str, str]] = {
    ("samsung-keyboard", "heval"): ("2026-12-26", "added 2026-12-26; first published build pending"),
    ("swiftkey", "swiftkey-gigaam"): ("2026-12-26", "added 2026-12-26; first published build pending"),
    ("samsung-internet", "sbrowserx"): ("2026-12-26", "added 2026-12-26; first published build pending"),
    ("gmail", "bearinmindcat"): ("2026-12-26", "added 2026-12-26; first published build pending"),
    ("swift-backup", "okish"): ("2026-12-26", "VirusTotal withheld the base APK (malicious verdict); not published"),
}
# Supplemental targets shipped inside another leg's APK; they never
# publish under their own source name (see find_unpublished_targets).
INTEGRATED_TARGETS = {
    ("gboard", "adobo"), ("gboard", "morning-entree"),
    ("gboard", "rambler-enhancements"), ("gboard", "gboard-tweaks"),
    ("gboard", "encarnian"), ("mi-fitness", "d3vv3"),
}


def _redact(text: str) -> str:
    """Redact secrets before problem text reaches the log (HQ-L-45)."""
    try:
        from src.redaction import redact_secrets

        return redact_secrets(text)
    except Exception:
        return re.sub(r"(ghp_|github_pat_|token=)[A-Za-z0-9_\\-]+", r"\\1***", text)


class Problems:
    def __init__(self) -> None:
        self.items: list[str] = []
        self.pending: list[str] = []

    def add(self, message: str) -> None:
        self.items.append(message)

    def add_pending(self, message: str) -> None:
        self.pending.append(message)

    def __bool__(self) -> bool:
        return bool(self.items)

    def fingerprint(self) -> str:
        """Stable identity of this problem set (HQ-L-46)."""
        digest = hashlib.sha256(
            "\n".join(sorted(self.items)).encode("utf-8")
        ).hexdigest()
        return digest[:16]

    def render_markdown(self) -> str:
        lines = ["# Download-link verification problems", ""]
        lines.append(
            f"<!-- download-link-problems:fingerprint={self.fingerprint()} -->"
        )
        lines.append("")
        lines.extend(f"- {item}" for item in self.items)
        if self.pending:
            lines.extend(["", "## Pending (not yet published, within deadline)", ""])
            lines.extend(f"- {item}" for item in self.pending)
        return "\n".join(lines) + "\n"


def _read(path: Path) -> str | None:
    return path.read_text(encoding="utf-8") if path.is_file() else None


def _stable_releases(releases: list[dict], *, include_prereleases: bool = False) -> list[dict]:
    """Coverage basis (HQ-L-47): drafts always out, prereleases out by default."""
    return [
        r
        for r in releases
        if not r.get("draft") and (include_prereleases or not r.get("prerelease"))
    ]


def _release_time(release: dict) -> datetime | None:
    raw = str(release.get("published_at") or release.get("created_at") or "")
    if not raw:
        return None
    try:
        parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def plausible_releases(
    releases: list[dict], *, include_prereleases: bool = False
) -> list[dict]:
    """Releases a catalog entry may legitimately be satisfied by (HQ-M-58).

    The newest stable release plus stable releases published within
    ``PLAUSIBLE_WINDOW_DAYS`` of it.  Ancient history is excluded, so
    an entry matching only an ancient asset fails, and old assets that
    belong to no current target cannot manufacture a cross-match.
    """
    stable = _stable_releases(releases, include_prereleases=include_prereleases)
    timed = [(r, _release_time(r)) for r in stable]
    dated = [t for _r, t in timed if t is not None]
    if not dated:
        return stable[:1]
    newest = max(dated)
    from datetime import timedelta

    cutoff = newest - timedelta(days=PLAUSIBLE_WINDOW_DAYS)
    return [r for r, t in timed if t is None or t >= cutoff]


def check_url_liveness(url: str, *, timeout: float = 15.0, opener=None) -> tuple[bool, str]:
    """Actually request ``url`` (HQ-H-01); return (alive, detail).

    HEAD first, GET (headers only) when the server refuses HEAD.
    Uses urllib — the same stdlib HTTP stack as the tree's other
    check scripts (check_upstream_sources, verify_japan_egress).
    ``opener`` is injectable so tests can use a local HTTP server.
    """
    open_fn = opener or urllib.request.urlopen
    for method in ("HEAD", "GET"):
        request = urllib.request.Request(
            url, method=method, headers={"User-Agent": "Morphe-AutoBuilds link check"}
        )
        try:
            with open_fn(request, timeout=timeout) as response:
                status = int(getattr(response, "status", 200) or 200)
            if status < 400:
                return True, f"HTTP {status}"
            if method == "HEAD" and status in (405, 501):
                continue
            return False, f"HTTP {status}"
        except urllib.error.HTTPError as error:
            if method == "HEAD" and error.code in (405, 501):
                continue
            return False, f"HTTP {error.code}"
        except Exception as error:  # DNS, TLS, timeout, connection refused
            return False, f"{type(error).__name__}: {error}"
    return False, "unreachable"


def _check_liveness(
    releases: list[dict], root: Path, problems: Problems, *, url_checker
) -> None:
    """Every direct-catalog release-asset URL must answer (HQ-H-01)."""
    targets = configured_targets(root / CONFIG)
    parsed, _unmatched, _rels = newest_assets(releases, targets=targets or None)
    seen: dict[str, object] = {}
    for item in parsed:
        seen.setdefault(item.url, item)
    for url, item in sorted(seen.items()):
        alive, detail = url_checker(url)
        if not alive:
            problems.add(
                f"[dead] Direct-download URL for {item.app}/{item.source} "
                f"(release tag {item.release_tag}) is not live: {url} "
                f"({detail}). If the target tag was never published, the "
                "entry is dead by construction until that release exists; "
                "this is a dead link, not catalog drift."
            )


def _check_direct(root: Path, releases: list[dict], repair: bool, problems: Problems) -> None:
    for path, language in ((DIRECT_EN, "en"), (DIRECT_JA, "ja")):
        expected = render_direct(
            releases,
            source_root=root / SOURCES,
            config_path=root / CONFIG,
            language=language,
        )
        current = _read(root / path)
        if current == expected:
            continue
        if repair:
            (root / path).write_text(expected, encoding="utf-8")
            print(f"Repaired drift in {path}.")
        else:
            problems.add(f"[drift] {path} differs from a fresh regeneration (drift).")


def _check_obtainium(root: Path, repair: bool, problems: Problems) -> str | None:
    current = _read(root / OBTAINIUM_MD)
    if current is None:
        problems.add(f"{OBTAINIUM_MD} is missing.")
        return None
    files = render_import_files(
        current,
        output_name=OBTAINIUM_MD.name,
        config_path=root / CONFIG,
        source_root=root / SOURCES,
    )
    for relative, expected in files.items():
        path = root / relative
        if _read(path) == expected:
            continue
        if repair:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(expected, encoding="utf-8")
            print(f"Repaired drift in {relative}.")
        else:
            problems.add(f"[drift] {relative} differs from a fresh regeneration (drift).")
    # Subset files the generator no longer produces are stale drift.
    import_dir = root / IMPORT_DIR
    if import_dir.is_dir():
        expected_names = {
            Path(relative).name for relative in files if relative.startswith(str(IMPORT_DIR))
        }
        for stale in sorted(import_dir.glob("obtainium-apps-*.json")):
            if stale.name in expected_names:
                continue
            if repair:
                stale.unlink()
                print(f"Removed stale subset {stale}.")
            else:
                problems.add(f"[drift] {stale} is a stale subset file (drift).")
    return files[OBTAINIUM_MD.name]


def check_obtainium_json_drift(root: Path) -> list[str]:
    """Regenerate-in-temp + diff for the Obtainium JSON files (HQ-M-62).

    Callable by validators (e.g. validate_repository) so a drifted
    ``obtainium-apps.json`` can be blocked before commit instead of
    only repaired after the fact.  Nothing under ``root`` is written:
    the regeneration happens against a temp copy of the inputs.
    """
    catalog = _read(root / OBTAINIUM_MD)
    if catalog is None:
        return [f"{OBTAINIUM_MD} is missing."]
    with tempfile.TemporaryDirectory() as tmp:
        tmp_root = Path(tmp)
        for name in (CONFIG, DIRECT_EN):
            source = root / name
            if source.is_file():
                (tmp_root / name).write_bytes(source.read_bytes())
        sources = root / SOURCES
        if sources.is_dir():
            (tmp_root / SOURCES).mkdir()
            for entry in sources.glob("*.json"):
                (tmp_root / SOURCES / entry.name).write_bytes(entry.read_bytes())
        files = render_import_files(
            catalog,
            output_name=OBTAINIUM_MD.name,
            config_path=tmp_root / CONFIG,
            source_root=tmp_root / SOURCES,
        )
    drift: list[str] = []
    for relative, expected in files.items():
        if not relative.endswith(".json"):
            continue
        if _read(root / relative) != expected:
            drift.append(f"{relative} differs from a fresh regeneration (drift).")
    return drift


def _simulate_obtainium(
    catalog_text: str, releases: list[dict], root: Path, problems: Problems
) -> None:
    targets = configured_target_order(root / CONFIG)
    scoped = plausible_releases(releases)
    asset_names = [
        str(asset.get("name") or "")
        for release in scoped
        for asset in release.get("assets") or []
        if isinstance(asset, dict)
    ]
    _header, sections = parse_catalog(catalog_text)
    for section in sections:
        for entry in section["entries"]:
            filt = _entry_filter(entry["payload"])
            target = _filter_target(filt, targets)
            label = entry["name"]
            if target is None:
                problems.add(
                    f"Obtainium entry '{label}' has a filter that matches no "
                    f"configured target: {filt}"
                )
                continue
            try:
                pattern = re.compile(filt)
            except re.error as error:
                problems.add(f"Obtainium entry '{label}' filter does not compile: {error}")
                continue
            matched = [name for name in asset_names if pattern.search(name)]
            if not matched:
                problems.add(
                    f"Obtainium entry '{label}' ({target[0]}/{target[1]}) matches "
                    "no asset in the plausible target releases; the registration "
                    "would never find an update."
                )
                continue
            for name in matched:
                parsed = parse_asset({"name": name, "browser_download_url": "x"})
                if parsed is None or (parsed.app, parsed.source) != target:
                    problems.add(
                        f"Obtainium entry '{label}' ({target[0]}/{target[1]}) "
                        f"also matches another target's asset: {name}"
                    )
                    break


def _check_unmatched(releases: list[dict], root: Path, problems: Problems) -> None:
    targets = configured_targets(root / CONFIG)
    scoped = _stable_releases(releases)
    _parsed, unmatched, _releases = newest_assets(scoped, targets=targets or None)
    for asset in unmatched:
        problems.add(
            "Newest release APK asset is not covered by the direct-download "
            f"catalog: {asset.get('name')} (fix the asset naming or the "
            "patch configuration; regeneration cannot place it)."
        )


def _vt_withheld_reason(root: Path, pair: tuple[str, str]) -> str:
    """Latest archived VirusTotal exclusion reason for a pair, if any."""
    archive = root / "release-details"
    if not archive.is_dir():
        return ""
    for candidate in sorted(archive.glob("*/virustotal-exclusions.json"), reverse=True):
        try:
            payload = json.loads(candidate.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        for item in payload.get("exclusions") or []:
            if (str(item.get("app_name")), str(item.get("source"))) == pair:
                return str(item.get("reason") or "")
        return ""
    return ""


def _check_pending(
    root: Path, releases: list[dict], problems: Problems, *, today: date
) -> None:
    """Unpublished configured targets: pending with deadline, or problem."""
    try:
        config = json.loads((root / CONFIG).read_text(encoding="utf-8"))
        entries = config.get("patch_list") or []
    except (OSError, json.JSONDecodeError):
        return  # config drift is reported by the other checks
    published: set[tuple[str, str]] = set()
    for release in releases:
        for asset in release.get("assets") or []:
            if isinstance(asset, dict):
                parsed = parse_asset(asset)
                if parsed is not None:
                    published.add((parsed.app.casefold(), parsed.source.casefold()))
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        pair = (str(entry.get("app_name") or ""), str(entry.get("source") or ""))
        if pair in INTEGRATED_TARGETS or (pair[0].casefold(), pair[1].casefold()) in published:
            continue
        label = f"{pair[0]}/{pair[1]}"
        if entry.get("skip_build") is True or entry.get("enabled") is False:
            reason = str(entry.get("skip_reason") or "").strip()
            review_after = str(entry.get("review_after") or "").strip()
            try:
                deadline = date.fromisoformat(review_after)
            except ValueError:
                deadline = None
            if reason and deadline is not None and today <= deadline:
                problems.add_pending(
                    f"[pending] {label} is skipped until review_after "
                    f"{review_after}: {reason}"
                )
            else:
                problems.add(
                    f"[pending-expired] {label} is skipped but its "
                    f"review_after ({review_after or 'missing/invalid'}) has "
                    "passed or no skip reason is recorded; re-check the leg "
                    "or renew the skip with a new review date."
                )
            continue
        record = PENDING_TARGETS.get(pair)
        if record is None:
            problems.add(
                f"[unpublished] {label} has no published APK and no pending "
                "record; publish it or register it in PENDING_TARGETS with "
                "its configuration-added date and reason."
            )
            continue
        since_raw, reason = record
        vt_reason = _vt_withheld_reason(root, pair)
        if vt_reason:
            reason = f"VirusTotal withheld: {vt_reason}"
        try:
            deadline = date.fromisoformat(since_raw) + timedelta(
                days=PENDING_DEADLINE_DAYS
            )
        except ValueError:
            deadline = None
        if deadline is not None and today <= deadline:
            problems.add_pending(
                f"[pending] {label} has no published APK yet "
                f"(added {since_raw}, deadline {deadline.isoformat()}): {reason}"
            )
        else:
            problems.add(
                f"[pending-expired] {label} still has no published APK past "
                f"its pending deadline "
                f"({deadline.isoformat() if deadline else 'invalid record'}): "
                f"{reason}"
            )


def verify(
    root: Path,
    history_payload: object,
    *,
    repair: bool,
    url_checker=None,
    include_prereleases: bool = False,
    today: date | None = None,
) -> Problems:
    problems = Problems()
    releases = _stable_releases(
        _flatten_releases(history_payload), include_prereleases=include_prereleases
    )
    _check_direct(root, releases, repair, problems)
    catalog_text = _check_obtainium(root, repair, problems)
    if catalog_text is not None:
        _simulate_obtainium(catalog_text, releases, root, problems)
    _check_unmatched(releases, root, problems)
    _check_pending(root, releases, problems, today=today or datetime.now(timezone.utc).date())
    if url_checker is not None:
        _check_liveness(releases, root, problems, url_checker=url_checker)
    return problems


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--history", default="release-history.json")
    parser.add_argument("--root", default=".")
    parser.add_argument(
        "--repair",
        action="store_true",
        help="rewrite drifted catalogs from the release history",
    )
    parser.add_argument("--report", default=None, help="write a problem report here")
    parser.add_argument(
        "--no-liveness",
        action="store_true",
        help="skip the HTTP liveness check of direct-download URLs",
    )
    args = parser.parse_args()

    root = Path(args.root)
    report_path = Path(args.report) if args.report else None
    try:
        payload = json.loads((root / args.history).read_text(encoding="utf-8"))
        checker = None if args.no_liveness else (lambda url: check_url_liveness(url))
        problems = verify(root, payload, repair=args.repair, url_checker=checker)
    except Exception as error:  # HQ-H-39/HQ-M-59: crash == problem code 2 + report
        problems = Problems()
        problems.add(
            "verify_download_links crashed before completing verification: "
            f"{type(error).__name__}: {error}"
        )
    if report_path is not None and (problems or problems.pending):
        # HQ-M-59: the report is written BEFORE failing, always, so a
        # later repair-commit/publish failure still leaves the entry
        # the issue step needs.  Pending entries are written too:
        # unpublished legs must stay visible, never hidden to go green.
        try:
            report_path.write_text(problems.render_markdown(), encoding="utf-8")
        except Exception as error:
            print(_redact(f"Could not write problem report: {error}"), file=sys.stderr)
    for item in problems.pending:
        print(_redact(f"Pending: {item}"))
    if problems:
        print(_redact(f"Verification found {len(problems.items)} problem(s):"))
        for item in problems.items:
            print(_redact(f" - {item}"))
        return 2
    print("Download-link catalogs verified: no drift, all filters match, "
          "newest release fully covered.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
