#!/usr/bin/env python3
"""Check that SETUP docs agree with the code (PDCA P-65).

SETUP.md / SETUP.ja.md are what a person reads during an incident, so
stale numbers there cause wrong recovery decisions (PDCA J-10: the docs
said job-log retention was 14 days while the code used 45/60, said
three scheduled jobs while four ran, and omitted dispatch inputs).
This script pins the load-bearing facts:

- retention / keep / cap numbers vs the constants in the code,
- the dispatch-input table vs build.yml's actual inputs,
- the scheduled-job list vs operations.yml,
- schedule wording vs the owner's decision (daily 23:00 JST check and
  build, repository checks after midnight JST; the old every-two-days
  cron and its month-boundary wobble are gone),
- VirusTotal wording (per-app hold, type-unsupported not counted),
- asset-transfer wording (draft-release hub plus 1-day artifacts),
- expiry-ledger and runtime-inventory entries vs
  scripts/check_maintenance_ledger.py,
- duplicated pins that must not drift: actionlint literal in
  configuration-check.yml vs tools-manifest.json, and the two
  go-version inputs in operations.yml vs each other.
- every workflow file, operations task option, and workflow
  ``secrets.*`` reference (names only) documented in both SETUP
  guides, and java-version inputs in agreement (2026-12-25
  reinspection D-06/D-08: the tables had silently fallen behind).

Exit code 0 means consistent; every mismatch is printed and the exit
code is 1.  Run from the repository root:

    python3 scripts/check_docs_consistency.py
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from check_maintenance_ledger import LEDGER  # noqa: E402


def _read(root: Path, rel: str) -> str:
    return (root / rel).read_text(encoding="utf-8")


def _int_constant(text: str, name: str) -> int:
    match = re.search(rf"^{name}\s*=\s*(\d+)", text, re.MULTILINE)
    if not match:
        raise ValueError(f"constant {name} not found")
    return int(match.group(1))


def check(root: Path) -> list[str]:
    problems: list[str] = []
    setup_en = _read(root, "SETUP.md")
    setup_ja = _read(root, "SETUP.ja.md")
    build_yml = _read(root, ".github/workflows/build.yml")
    operations_yml = _read(root, ".github/workflows/operations.yml")
    validation_yml = _read(root, ".github/workflows/configuration-check.yml")
    archive_py = _read(root, "scripts/archive_job_logs.py")
    cache_policy_py = _read(root, "src/cache_policy.py")

    def require(cond: bool, message: str) -> None:
        if not cond:
            problems.append(message)

    # --- Retention / keep / cap numbers vs code constants ----------
    retention = _int_constant(archive_py, "RETENTION_DAYS")
    report_retention = _int_constant(archive_py, "REPORT_RETENTION_DAYS")
    max_assets = _int_constant(archive_py, "MAX_ARCHIVE_ASSETS")
    keep_match = re.search(
        r'"base-apk": CacheDraft\(.*?default_keep_versions=(\d+)',
        cache_policy_py,
        re.DOTALL,
    )
    require(keep_match is not None, "base-apk keep versions not found in cache_policy.py")
    base_keep = int(keep_match.group(1)) if keep_match else -1
    for label, doc in (("SETUP.md", setup_en), ("SETUP.ja.md", setup_ja)):
        require(
            f"{retention}" in doc and f"{report_retention}" in doc,
            f"{label}: job-log retention {retention}/{report_retention} days "
            "not documented",
        )
        require(
            f"{max_assets}" in doc,
            f"{label}: job-log asset cap {max_assets} not documented",
        )
        require(
            f"{base_keep}" in doc and "BASE_APK_CACHE_KEEP" in doc,
            f"{label}: base-APK keep {base_keep} versions not documented",
        )

    # --- Dispatch inputs vs build.yml -------------------------------
    inputs_block = re.search(
        r"workflow_dispatch:\s*\n\s+inputs:\n(.*?)\n\njobs:", build_yml, re.DOTALL
    )
    require(inputs_block is not None, "build.yml dispatch inputs not found")
    input_names = (
        re.findall(r"^      ([a-z_]+):", inputs_block.group(1), re.MULTILINE)
        if inputs_block
        else []
    )
    require(bool(input_names), "build.yml dispatch inputs parsed as empty")
    for name in input_names:
        for label, doc in (("SETUP.md", setup_en), ("SETUP.ja.md", setup_ja)):
            require(
                f"`{name}`" in doc,
                f"{label}: build.yml dispatch input {name} not documented",
            )

    # --- Scheduled operations jobs ----------------------------------
    for job in (
        "check-upstream",
        "check-slot-guard",
        "housekeeping-slot-guard",
        "update-tool-manifest",
        "verify-download-links",
        "backup-repository",
    ):
        require(
            f"  {job}:" in operations_yml,
            f"operations.yml: scheduled job {job} missing",
        )
        for label, doc in (("SETUP.md", setup_en), ("SETUP.ja.md", setup_ja)):
            require(
                job in doc,
                f"{label}: scheduled job {job} not documented",
            )

    # --- Schedule wording (owner decision 2026-12-15) ---------------
    for label, doc in (("SETUP.md", setup_en), ("SETUP.ja.md", setup_ja)):
        require("23:00" in doc, f"{label}: daily 23:00 JST schedule not documented")
    stale_en = [
        "once every two days",
        "every two days",
        "03:17 UTC",
        "12:17",
        "three jobs",
        "14-day",
        "do not exchange files through GitHub Actions artifacts",
        "blocks the release",
        "periodically probes",
    ]
    stale_ja = [
        "2日に1回",
        "03:17 UTC",
        "12:17",
        "14日間",
        "アーティファクトは使いません",
        "fail-closedでReleaseを止めます",
        "定期probe",
    ]
    for phrase in stale_en:
        require(phrase not in setup_en, f"SETUP.md: stale wording remains: {phrase!r}")
    for phrase in stale_ja:
        require(phrase not in setup_ja, f"SETUP.ja.md: stale wording remains: {phrase!r}")

    # --- Asset transfer and VirusTotal wording ----------------------
    for label, doc in (("SETUP.md", setup_en), ("SETUP.ja.md", setup_ja)):
        for token in ("leg-meta", "leg-status", "build-output", "api-count"):
            require(
                token in doc,
                f"{label}: 1-day artifact {token} not documented",
            )
        require(
            "type-unsupported" in doc,
            f"{label}: type-unsupported verdict rule not documented",
        )

    # --- Expiry ledger / runtime inventory vs docs ------------------
    for item in LEDGER:
        # Docs list the secret/certificate name; runtime entries are
        # listed by their pin text (e.g. "Python 3.11").
        token = item.name.split(" ")[0]
        require(
            token in setup_en,
            f"SETUP.md: ledger entry {item.name} not documented",
        )
        require(
            token in setup_ja,
            f"SETUP.ja.md: ledger entry {item.name} not documented",
        )
    require(
        "3021-04-18" in setup_en and "3021-04-18" in setup_ja,
        "keystore certificate expiry 3021-04-18 not documented",
    )

    # --- Duplicated pins must not drift -----------------------------
    manifest = json.loads(_read(root, "tools-manifest.json"))
    actionlint = manifest["tools"]["actionlint"]
    # configuration-check.yml reads the pin from the manifest
    # directly (PDCA P-64); a reintroduced literal must not drift.
    manifest_version = actionlint["version"].lstrip("v")
    manifest_sha = next(iter(actionlint["assets"].values()))["sha256"]
    require(
        'manifest["tools"]["actionlint"]' in validation_yml,
        "configuration-check.yml does not read the actionlint pin "
        "from tools-manifest.json",
    )
    literal_version = re.search(r"ACTIONLINT_VERSION:\s*([0-9.]+)", validation_yml)
    literal_sha = re.search(r"ACTIONLINT_SHA256:\s*([0-9a-f]{64})", validation_yml)
    require(
        literal_version is None
        or literal_version.group(1) == manifest_version,
        "configuration-check.yml actionlint version differs from "
        f"tools-manifest.json ({manifest_version})",
    )
    require(
        literal_sha is None or literal_sha.group(1) == manifest_sha,
        "configuration-check.yml actionlint SHA-256 differs from "
        "tools-manifest.json",
    )
    go_versions = re.findall(r"go-version:\s*'([^']+)'", operations_yml)
    require(
        len(go_versions) >= 1 and len(set(go_versions)) == 1,
        f"operations.yml go-version inputs disagree: {go_versions}",
    )
    if go_versions:
        require(
            go_versions[0] in setup_en,
            f"SETUP.md: Go {go_versions[0]} runtime pin not documented",
        )

    # Runtime pins documented vs workflows.
    python_action = _read(root, ".github/actions/setup-python-project/action.yml")
    python_version = re.search(
        r"python-version:\n(?:.*\n)*?\s+default:\s*'([^']+)'",
        python_action,
    ) or re.search(r"python-version:\s*'([^']+)'", python_action)
    require(python_version is not None, "python-version input not found")
    if python_version:
        require(
            f"Python {python_version.group(1)}" in setup_en,
            "SETUP.md: Python runtime pin not documented",
        )
    # --- Workflow / task / secret tables vs reality (D-06) ----------
    workflow_files = sorted(
        path.name for path in (root / ".github" / "workflows").glob("*.yml"))
    require(bool(workflow_files), "no workflow files found")
    for name in workflow_files:
        for label, doc in (("SETUP.md", setup_en), ("SETUP.ja.md", setup_ja)):
            require(name in doc, f"{label}: workflow {name} not documented")
    task_options = re.findall(
        r"^          - ([a-z][a-z-]*)$", operations_yml, re.MULTILINE)
    # The task choice list is the first options block; slot options
    # (manual / external-2300-jst / external-0037-jst) are
    # documented in prose instead.
    task_options = [o for o in task_options
                    if o not in ("manual", "external-2300-jst",
                                 "external-0037-jst")]
    require(bool(task_options), "operations task options parsed as empty")
    for option in task_options:
        for label, doc in (("SETUP.md", setup_en), ("SETUP.ja.md", setup_ja)):
            require(f"`{option}`" in doc,
                    f"{label}: operations task {option} not documented")
    secret_names = set()
    for name in workflow_files:
        secret_names |= set(re.findall(
            r"secrets\.([A-Z][A-Z0-9_]*)",
            _read(root, f".github/workflows/{name}")))
    secret_names.discard("GITHUB_TOKEN")
    for secret in sorted(secret_names):
        for label, doc in (("SETUP.md", setup_en), ("SETUP.ja.md", setup_ja)):
            require(f"`{secret}`" in doc,
                    f"{label}: secret {secret} not documented (name only)")
    java_versions = []
    for name in workflow_files:
        java_versions += re.findall(
            r"java-version:\s*'([^']+)'",
            _read(root, f".github/workflows/{name}"))
    require(
        len(java_versions) >= 1 and len(set(java_versions)) == 1,
        f"java-version inputs disagree: {java_versions}",
    )

    require("ubuntu-24.04" in setup_en, "SETUP.md: ubuntu-24.04 pin not documented")
    require(
        "Temurin" in setup_en and "21" in setup_en,
        "SETUP.md: Temurin JDK 21 pin not documented",
    )

    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--root",
        default=".",
        help="repository root (default: current directory)",
    )
    args = parser.parse_args(argv)
    problems = check(Path(args.root))
    if problems:
        for problem in problems:
            print(f"docs inconsistency: {problem}")
        return 1
    print("SETUP docs are consistent with the code.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
