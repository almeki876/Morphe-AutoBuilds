"""Record VirusTotal verdict recheck requests; never send by default.

When a base APK is withheld because an engine returned a malicious or
suspicious verdict, this module prepares one recheck-request draft per
(SHA-256, engine) pair and records it as a GitHub issue.  The same pair
is recorded at most once ever: existing issues in any state are checked
before creating a new one, and a failed listing aborts instead of
risking a duplicate.

Sending is deliberately NOT automated here.  A detection may be a true
positive, so the draft asks the vendor to re-examine the file without
asserting a false positive.  Mail may only be sent by a human-approved
step after every safety condition in ``send_blockers`` is satisfied;
the build workflow never sends mail.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
from dataclasses import dataclass
from typing import Callable, Iterable, Mapping

# Vendor recheck contacts verified from the vendor's own published
# false-positive / sample-submission guidance.  Engines absent here
# get a draft marked "contact unknown" and must not be mailed until a
# contact is verified and added.
VENDOR_CONTACTS: dict[str, str] = {
    "huorong": "seclab@huorong.cn",
}

# Optional app-developer contacts, keyed by app_name, verified from
# the developer's published support address.
DEVELOPER_CONTACTS: dict[str, str] = {
    "swift-backup": "support@swiftapps.org",
}

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

Runner = Callable[..., subprocess.CompletedProcess]


class RecheckRecordError(RuntimeError):
    """A recheck draft could not be recorded without risking a duplicate."""


@dataclass(frozen=True)
class RecheckRequest:
    app_name: str
    source: str
    sha256: str
    engine: str
    category: str
    detection: str
    permalink: str
    release_tag: str

    @property
    def key(self) -> str:
        return f"{self.sha256}:{self.engine.casefold()}"

    @property
    def vendor_contact(self) -> str:
        return VENDOR_CONTACTS.get(self.engine.casefold(), "")

    @property
    def developer_contact(self) -> str:
        return DEVELOPER_CONTACTS.get(self.app_name, "")


def requests_from_exclusions(
    exclusions: Iterable[Mapping], release_tag: str
) -> list[RecheckRequest]:
    """Extract one request per (sha256, engine), order-preserving."""
    seen: set[str] = set()
    requests: list[RecheckRequest] = []
    for exclusion in exclusions:
        for item in exclusion.get("detections") or []:
            if not isinstance(item, Mapping):
                continue
            sha256 = str(item.get("sha256") or "").casefold()
            engine = str(item.get("engine") or "").strip()
            category = str(item.get("category") or "").strip()
            if not _SHA256_RE.match(sha256) or not engine:
                continue
            if category not in {"malicious", "suspicious"}:
                continue
            request = RecheckRequest(
                app_name=str(exclusion.get("app_name") or "unknown"),
                source=str(exclusion.get("source") or "unknown"),
                sha256=sha256,
                engine=engine,
                category=category,
                detection=str(item.get("detection") or ""),
                permalink=str(item.get("permalink") or ""),
                release_tag=release_tag,
            )
            if request.key in seen:
                continue
            seen.add(request.key)
            requests.append(request)
    return requests


def issue_title(request: RecheckRequest) -> str:
    return (
        f"[VT Recheck] {request.sha256[:12]} {request.engine} "
        f"- verdict recheck draft (not sent)"
    )


def draft_email(request: RecheckRequest) -> str:
    """Neutral recheck request text; never asserts a false positive."""
    detection = request.detection or "(detection name not recorded)"
    permalink = request.permalink or (
        f"https://www.virustotal.com/gui/file/{request.sha256}"
    )
    return (
        f"Subject: Request to re-examine VirusTotal detection "
        f"for SHA-256 {request.sha256}\n"
        "\n"
        "Hello,\n"
        "\n"
        f"VirusTotal currently reports the file below as "
        f"{request.category} by {request.engine} "
        f"(detection: {detection}).\n"
        "\n"
        f"- SHA-256: {request.sha256}\n"
        f"- VirusTotal report: {permalink}\n"
        f"- App: {request.app_name}\n"
        "\n"
        "We do not know whether this detection is correct. Please "
        "re-examine the file and let us know whether the verdict "
        "stands. The app is withheld from distribution while the "
        "verdict is unresolved.\n"
        "\n"
        "Thank you.\n"
    )


def send_blockers(
    request: RecheckRequest,
    *,
    approved: bool,
    smtp_configured: bool,
) -> list[str]:
    """Every condition that must clear before any mail may be sent."""
    blockers: list[str] = []
    if not approved:
        blockers.append(
            "explicit human approval to send this request is missing"
        )
    if not request.vendor_contact or not _EMAIL_RE.match(
        request.vendor_contact
    ):
        blockers.append(
            f"no verified recheck contact for engine {request.engine}"
        )
    if not smtp_configured:
        blockers.append("no approved mail-sending route is configured")
    return blockers


def _smtp_configured(env: Mapping[str, str]) -> bool:
    return all(
        env.get(name)
        for name in ("VT_RECHECK_SMTP_HOST", "VT_RECHECK_SMTP_FROM")
    )


def issue_body(request: RecheckRequest) -> str:
    blockers = send_blockers(
        request,
        approved=os.environ.get("VT_RECHECK_SEND_APPROVED") == "1",
        smtp_configured=_smtp_configured(os.environ),
    )
    blocker_lines = "\n".join(f"- {item}" for item in blockers) or "- none"
    return f"""A base APK was withheld by the VirusTotal gate. This issue records a prepared verdict-recheck request. **No email has been sent.**

- **App:** {request.app_name} ({request.source})
- **SHA-256:** `{request.sha256}`
- **Engine:** {request.engine} ({request.category})
- **Detection:** {request.detection or '(not recorded)'}
- **VirusTotal report:** {request.permalink or '(not recorded)'}
- **Release:** {request.release_tag or 'unknown'}
- **Vendor contact:** {request.vendor_contact or 'unknown - verify before any sending'}
- **Developer contact:** {request.developer_contact or 'unknown'}
- **Dedupe key:** `vt-recheck-key: {request.key}`

## Send safety conditions (all must clear first)

{blocker_lines}

Sending additionally requires re-checking that the verdict is still current, that this exact (SHA-256, engine) pair has not already been mailed, and that the text below is used without asserting a false positive.

## Prepared draft (not sent)

```text
{draft_email(request)}```

This issue was created automatically. It records the draft only; it does not send mail and does not change the fail-closed VirusTotal gate.
"""


def _existing_titles(runner: Runner) -> set[str]:
    result = runner(
        [
            "gh", "issue", "list", "--state", "all", "--limit", "5000",
            "--json", "title",
        ],
        capture_output=True,
        text=True,
        timeout=120,
    )
    if result.returncode != 0:
        raise RecheckRecordError(
            "could not list existing issues; refusing to record "
            "recheck drafts against an unknown snapshot "
            f"(gh exit {result.returncode})"
        )
    try:
        items = json.loads(result.stdout or "[]")
    except ValueError as error:
        raise RecheckRecordError(
            "existing-issue listing was not valid JSON; refusing to "
            "record recheck drafts"
        ) from error
    if not isinstance(items, list):
        raise RecheckRecordError(
            "existing-issue listing was not a list; refusing to "
            "record recheck drafts"
        )
    return {
        str(item.get("title") or "")
        for item in items
        if isinstance(item, Mapping)
    }


def record_requests(
    exclusions: Iterable[Mapping],
    release_tag: str,
    *,
    runner: Runner = subprocess.run,
    dry_run: bool = False,
) -> int:
    """Create at most one draft issue per (sha256, engine), ever."""
    requests = requests_from_exclusions(exclusions, release_tag)
    if not requests:
        print("No VirusTotal detections to record recheck drafts for.")
        return 0
    if dry_run:
        for request in requests:
            print(f"[dry-run] would record: {issue_title(request)}")
        return len(requests)
    existing = _existing_titles(runner)
    created = 0
    for request in requests:
        title = issue_title(request)
        if title in existing:
            print(f"Recheck draft already recorded, skipping: {title}")
            continue
        result = runner(
            ["gh", "issue", "create", "--title", title,
             "--body", issue_body(request)],
            capture_output=True,
            text=True,
            timeout=120,
        )
        if result.returncode != 0:
            raise RecheckRecordError(
                f"could not create recheck draft issue {title!r} "
                f"(gh exit {result.returncode})"
            )
        existing.add(title)
        created += 1
        print(f"Recorded recheck draft (not sent): {title}")
    return created
