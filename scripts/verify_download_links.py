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
- Simulation: every Obtainium entry is replayed the way the client
  resolves it — releases scanned newest-first, prereleases and
  fallback-to-older-releases honoured from the entry's own settings,
  required settings checked against the generator's contract, and
  the scan bounded to the newest ``CLIENT_RELEASE_WINDOW`` releases
  the client actually fetches in one page.  Pooling assets across
  releases (the old simulation) certified registrations that a real
  device reports as "Needs attention" after a source replacement
  (2026-12-29): an old-source filter still matched an ancient asset
  in the pool while matching no current release.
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
    MIGRATIONS_FILE,
    REQUIRED_SETTINGS,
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

# Obtainium's GitHub source requests one page of 100 releases; a
# registration whose newest matching asset is older than that page
# matches nothing on a device ("Needs attention"), however healthy
# the full history looks.  The simulation therefore scans at most
# this many newest candidate releases.
CLIENT_RELEASE_WINDOW = 100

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


def _check_obtainium(
    root: Path, repair: bool, problems: Problems, releases: list[dict] | None = None
) -> str | None:
    current = _read(root / OBTAINIUM_MD)
    if current is None:
        problems.add(f"{OBTAINIUM_MD} is missing.")
        return None
    files = render_import_files(
        current,
        output_name=OBTAINIUM_MD.name,
        config_path=root / CONFIG,
        source_root=root / SOURCES,
        releases=releases,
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
        for name in (CONFIG, DIRECT_EN, MIGRATIONS_FILE):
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


def _entry_settings(payload: dict) -> dict:
    try:
        settings = json.loads(payload.get("additionalSettings") or "{}")
    except (ValueError, TypeError):
        return {}
    return settings if isinstance(settings, dict) else {}


def _simulate_obtainium(
    catalog_text: str, releases: list[dict], root: Path, problems: Problems
) -> None:
    """Replay each registration the way Obtainium/ObtainX resolves it.

    Releases are scanned newest-first; the entry's own
    ``includePrereleases`` / ``fallbackToOlderReleases`` settings
    decide which releases are candidates, exactly as on a device.
    The scan is bounded to the newest ``CLIENT_RELEASE_WINDOW``
    candidate releases (one client page): a filter matching only an
    older release — the classic replaced-source registration — is
    reported, where a pooled-asset check over the whole history
    would pass it.  A current-source leg whose app simply was not
    in the newest incremental releases still passes via fallback,
    as it does on a device.
    """
    targets = configured_target_order(root / CONFIG)
    _header, sections = parse_catalog(catalog_text)
    for section in sections:
        for entry in section["entries"]:
            label = entry["name"]
            filt = _entry_filter(entry["payload"])
            settings = _entry_settings(entry["payload"])
            for key, required in REQUIRED_SETTINGS.items():
                actual = settings.get(key)
                if actual != required or (
                    isinstance(required, bool) and not isinstance(actual, bool)
                ):
                    problems.add(
                        f"[settings] Obtainium entry '{label}' has {key}="
                        f"{settings.get(key)!r}, must be {required!r}; with "
                        "incremental releases this registration cannot "
                        "track updates on a device."
                    )
            target = _filter_target(filt, targets)
            if target is None:
                problems.add(
                    f"Obtainium entry '{label}' has a filter that matches no "
                    f"configured target: {filt} (a replaced source leaves "
                    "exactly this stale registration behind; see "
                    "obtainium-migrations.json)"
                )
                continue
            try:
                pattern = re.compile(filt)
            except re.error as error:
                problems.add(f"Obtainium entry '{label}' filter does not compile: {error}")
                continue
            # The client fetches one page of the newest releases; a
            # date window on top of that (the old HQ-M-58 plausible
            # window) falsely condemns slow-updating apps whose
            # newest asset is inside the page but older than the
            # window.  The page bound alone is the device behaviour.
            candidates = _stable_releases(
                releases,
                include_prereleases=settings.get("includePrereleases") is True,
            )
            candidates.sort(
                key=lambda r: _release_time(r) or datetime.min.replace(tzinfo=timezone.utc),
                reverse=True,
            )
            if settings.get("fallbackToOlderReleases") is not True:
                candidates = candidates[:1]
            else:
                candidates = candidates[:CLIENT_RELEASE_WINDOW]
            matched_release = None
            matched_names: list[str] = []
            for release in candidates:
                names = [
                    str(asset.get("name") or "")
                    for asset in release.get("assets") or []
                    if isinstance(asset, dict)
                ]
                hits = [name for name in names if pattern.search(name)]
                if hits:
                    matched_release = release
                    matched_names = hits
                    break
            if matched_release is None:
                problems.add(
                    f"Obtainium entry '{label}' ({target[0]}/{target[1]}) matches "
                    f"no asset in the newest {len(candidates)} release(s) "
                    "scanned newest-first with its own fallback/prerelease "
                    "settings; the registration would never find an update "
                    "(on a device this is 'Needs attention')."
                )
                continue
            for name in matched_names:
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
    all_releases = [
        release
        for release in _flatten_releases(history_payload)
        if not release.get("draft")
    ]
    releases = _stable_releases(
        all_releases, include_prereleases=include_prereleases
    )
    _check_direct(root, releases, repair, problems)
    catalog_text = _check_obtainium(root, repair, problems, releases=all_releases)
    if catalog_text is not None:
        # Simulation sees prereleases too: each entry's own
        # includePrereleases setting decides, as on a device.
        _simulate_obtainium(catalog_text, all_releases, root, problems)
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
