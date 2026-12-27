"""Write per-matrix patch status artifacts and validate critical build contracts.

FC-H-02 / HQ-M-69: every payload this script creates (the
``build-status/*.txt`` body, the enriched ``*.json`` report, and
the step-summary text derived from them) is redacted through
``src/redaction.py`` AT CREATION -- log-derived producers
(:func:`tail_text`, :func:`error_lines`, the runtime-outcome and
failure-entry builders) redact their own output, and ``main()``
runs the assembled payloads through the redactor once more before
writing.  Safety must not depend on a single downstream redaction
in the failure reporter.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import zipfile
from pathlib import Path


def _load_write_text_atomic():
    """Load src/atomic_write.py by path (R7-B-10).

    This script runs from a pristine checkout in a job with no project
    dependencies installed, so it deliberately does not import the
    ``src`` package — ``src/__init__.py`` pulls in curl_cffi/PyGithub.
    Same by-path pattern as report_build_failure's redaction loader.
    """
    import importlib.util

    path = Path(__file__).resolve().parent.parent / "src" / "atomic_write.py"
    spec = importlib.util.spec_from_file_location("_morphe_atomic_write", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.write_text_atomic


write_text_atomic = _load_write_text_atomic()


def _load_redact_secrets():
    """Load src/redaction.py by path (FC-H-02 / HQ-M-69).

    Same by-path pattern as :func:`_load_write_text_atomic`:
    ``redaction.py`` is stdlib-only, so the no-deps pristine job can
    use the shared redactor without importing the ``src`` package.
    """
    import importlib.util

    path = Path(__file__).resolve().parent.parent / "src" / "redaction.py"
    spec = importlib.util.spec_from_file_location("_morphe_redaction", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.redact_secrets


redact_secrets = _load_redact_secrets()


SKIP_RE = re.compile(
    r"Skipping disabled:\s*(?P<name>.+?)\s*\((?P<reason>[^)]*)\)",
    re.IGNORECASE,
)
UNSUPPORTED_RE = re.compile(
    r'["“](?P<name>.+?)["”]\s+is not supported in this version\.?(?P<detail>.*)',
    re.IGNORECASE,
)

# The patch CLI styles parts of its log lines with ANSI escapes
# (e.g. "\x1b[3mpatch\x1b[0m\x1b[2m=\x1b[0m...").  Log-derived text
# is persisted into build-report.json and later rendered on the
# search site, where the raw escapes showed up verbatim in
# excludedPatches reasons (2026-12-28 catalog, youtube/anddea).
# Strip them at every log/report ingestion point below.
ANSI_RE = re.compile(
    r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])"
)


def strip_ansi(value: object) -> str:
    return ANSI_RE.sub("", str(value or ""))


def tail_text(path: Path, lines: int) -> str:
    if not path.is_file():
        return ""
    return redact_secrets(strip_ansi(
        "\n".join(
            path.read_text(encoding="utf-8", errors="replace").splitlines()[-lines:]
        )
    ))

ERROR_LINE_MARKERS = ("❌", "error", "exception", "traceback", "failed", "fatal")


def error_lines(path: Path, limit: int = 60) -> list[str]:
    """Collect error-bearing lines from the head of the log.

    The fixed-size tail alone drops provider-chain failures that happen
    early in the log, so error lines are gathered separately from the top.
    """
    if not path.is_file():
        return []
    found: list[str] = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        lowered = line.casefold()
        if any(marker in lowered for marker in ERROR_LINE_MARKERS):
            found.append(redact_secrets(strip_ansi(line)[:500]))
            if len(found) >= limit:
                break
    return found



def output_apk_candidates(app: str) -> list[Path]:
    """Final signed APKs in the working directory for ``app``.

    The patcher writes the signed output as
    ``{app}-{arch}-{source_name}-v{version}.apk`` next to intermediates
    (``*-patch-v*``) and staged/base files; only the signed outputs are
    the job's deliverables, and downstream attribution needs their exact
    names (see scripts/draft_release.py collect).
    """
    return sorted(
        apk
        for apk in Path(".").glob(f"{app}-*.apk")
        if not apk.name.startswith(("cached-", ".build-", "base-"))
        and "-patch-v" not in apk.name
    )


def _anddea_icon_contract(app: str) -> tuple[str, str] | None:
    return {
        "youtube": ("patch-assets/anddea/youtube/xisr_evergreen", "YouTube"),
        "youtube-music": (
            "patch-assets/anddea/youtube-music/xisr_yellow",
            "YouTube Music",
        ),
    }.get(app)


def validate_anddea_output(app: str, source: str) -> list[str]:
    """Fail closed if Anddea custom adaptive icon bytes did not reach the APK.

    The patch CLI saying "applied" is not sufficient: the final artifact is the
    contract. We compare the exact vendored foreground/background PNG bytes
    against every PNG packaged in the resulting APK. This catches silent
    fallback to the stock launcher icon after resource merge/repackaging.
    """
    if source != "revanced-anddea":
        return []
    contract = _anddea_icon_contract(app)
    if contract is None:
        return []

    root = Path(__file__).resolve().parents[1]
    icon_root = root / contract[0]
    if not icon_root.is_dir():
        return [f"Anddea {contract[1]} icon source directory is missing: {icon_root}"]

    expected: dict[str, set[str]] = {"foreground": set(), "background": set()}
    for density_dir in sorted(icon_root.glob("mipmap-*")):
        for kind, filename in (
            ("foreground", "morphe_adaptive_foreground_custom.png"),
            ("background", "morphe_adaptive_background_custom.png"),
        ):
            path = density_dir / filename
            if not path.is_file():
                return [f"Anddea {contract[1]} {kind} source is missing: {path}"]
            expected[kind].add(hashlib.sha256(path.read_bytes()).hexdigest())

    apk_candidates = output_apk_candidates(app)
    if not apk_candidates:
        return [f"Anddea {contract[1]} validation found no output APK"]

    errors: list[str] = []
    for apk in apk_candidates:
        try:
            with zipfile.ZipFile(apk) as archive:
                png_hashes = {
                    hashlib.sha256(archive.read(name)).hexdigest()
                    for name in archive.namelist()
                    if name.casefold().endswith(".png")
                }
        except (OSError, zipfile.BadZipFile, KeyError) as error:
            errors.append(f"Anddea {contract[1]} validation could not inspect {apk}: {error}")
            continue

        for kind, hashes in expected.items():
            if not hashes.intersection(png_hashes):
                errors.append(
                    f"Anddea {contract[1]} {kind} asset is absent from final APK {apk.name}; "
                    "patch application cannot be considered successful"
                )
    return errors


def verify_handover_digests(
    handover_path: Path = Path("build-handover.txt"),
    root: Path = Path("."),
) -> list[str]:
    """Verify handover-listed outputs against their SHA-256 digests (HQ-H-07).

    Returns error strings; empty when the manifest is absent (legacy
    legs) or every listed file exists with a matching digest.  The
    upload job must call this before publishing: wiring point is
    ``main()`` below for the build-status leg, and the upload job's
    record step must treat a non-empty result as fatal.
    """
    if not handover_path.is_file():
        return []
    errors: list[str] = []
    pending: str | None = None
    for line in handover_path.read_text(encoding="utf-8").splitlines():
        if line.startswith("file="):
            pending = line[len("file="):].strip()
        elif line.startswith("sha256=") and pending:
            expected = line[len("sha256="):].strip()
            artifact = root / pending
            if not artifact.is_file():
                errors.append(f"handover output is missing: {pending}")
            else:
                actual = hashlib.sha256(artifact.read_bytes()).hexdigest()
                if actual != expected:
                    errors.append(
                        f"handover digest mismatch for {pending}: "
                        f"manifest {expected}, actual {actual}"
                    )
            pending = None
    return errors


def reverify_output_identity(apk_names: list[str], root: Path = Path(".")) -> list[str]:
    """Re-verify recorded output APKs at upload/record time (HQ-M-13).

    Beyond the Anddea icon contract: every recorded output that exists
    on disk must be a readable ZIP carrying AndroidManifest.xml and at
    least one DEX -- a substituted or truncated file is an error, not
    a warning.  (Full package/version identity is verified by the
    handover digest check above plus the build-side identity gate;
    this pristine-checkout script cannot import the aapt toolchain.)
    """
    errors: list[str] = []
    for name in apk_names:
        artifact = root / name
        if not artifact.is_file():
            continue
        try:
            with zipfile.ZipFile(artifact) as archive:
                names = set(archive.namelist())
        except (OSError, zipfile.BadZipFile) as error:
            errors.append(f"recorded output {name} is not a readable APK: {error}")
            continue
        if "AndroidManifest.xml" not in names:
            errors.append(f"recorded output {name} has no AndroidManifest.xml")
        if not any(n == "classes.dex" or re.fullmatch(r"classes\d+\.dex", n) for n in names):
            errors.append(f"recorded output {name} has no DEX files")
    return errors


def runtime_patch_outcomes(build_log: Path) -> list[dict[str, str]]:
    """Extract runtime-only patch outcomes from the complete patch CLI log."""
    if not build_log.is_file():
        return []

    found: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for raw_line in build_log.read_text(encoding="utf-8", errors="replace").splitlines():
        line = strip_ansi(raw_line)
        skip = SKIP_RE.search(line)
        if skip:
            name = skip.group("name").strip()
            raw_reason = skip.group("reason").strip()
            category = (
                "runtime-skipped-default"
                if "default" in raw_reason.casefold()
                else "runtime-skipped"
            )
            reason = redact_secrets(raw_reason) or "CLI skipped this patch at runtime"
            key = (name, category)
            if name and key not in seen:
                seen.add(key)
                found.append({"name": name, "category": category, "reason": reason})
            continue

        unsupported = UNSUPPORTED_RE.search(line)
        if unsupported:
            name = unsupported.group("name").strip()
            detail = unsupported.group("detail").strip()
            reason = "not supported in this APK version"
            if detail:
                reason += f". {redact_secrets(detail)}"
            key = (name, "unsupported")
            if name and key not in seen:
                seen.add(key)
                found.append(
                    {"name": name, "category": "unsupported", "reason": reason}
                )
    return found


def _failure_entry(name: object, reason: object) -> dict[str, str] | None:
    patch = strip_ansi(name).strip()
    if not patch:
        return None
    return {
        "name": patch,
        "reason": redact_secrets(strip_ansi(reason or "-").strip()) or "-",
    }


def enrich_report(report: dict, build_log: Path) -> dict:
    """Preserve configured exclusions and add runtime skip/unsupported/failure facts."""
    enriched = dict(report)
    failures: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()

    for collection in (
        report.get("feature_failures") or [],
        report.get("excluded_patches") or [],
    ):
        if not isinstance(collection, list):
            continue
        for item in collection:
            if not isinstance(item, dict):
                continue
            entry = _failure_entry(item.get("name"), item.get("reason"))
            if entry is None:
                continue
            key = (entry["name"], entry["reason"])
            if key not in seen:
                seen.add(key)
                failures.append(entry)

    for item in runtime_patch_outcomes(build_log):
        reason = f"[{item['category']}] {item['reason']}"
        entry = _failure_entry(item["name"], reason)
        if entry is None:
            continue
        key = (entry["name"], entry["reason"])
        if key not in seen:
            seen.add(key)
            failures.append(entry)

    failed = report.get("failed_patches") or []
    if isinstance(failed, list):
        for name in failed:
            entry = _failure_entry(name, "[failed] CLI reported patch application failure")
            if entry is None:
                continue
            key = (entry["name"], entry["reason"])
            if key not in seen:
                seen.add(key)
                failures.append(entry)

    enriched["feature_failures"] = failures
    return enriched


def patch_summary(report: dict | None, build_log: Path) -> str:
    lines = ["", "### Patch application details"]
    if report:
        lines.extend(
            [
                f"- **Patch source:** `{report.get('source_name') or report.get('source') or '-'}`",
                f"- **Status:** `{report.get('lifecycle_status') or report.get('status') or '-'}`",
                "",
                "**Applied patches**",
            ]
        )
        applied = report.get("applied_patches") or []
        lines.extend(f"- `{name}`" for name in applied)
        lines.extend(["", "**Excluded / runtime-not-applied patches**"])
        excluded = report.get("feature_failures") or report.get("excluded_patches") or []
        for item in excluded:
            if isinstance(item, dict):
                lines.append(f"- `{item.get('name') or '-'}`: {item.get('reason') or '-'}")
    else:
        lines.append("- No patch report was produced before the failure.")

    errors = error_lines(build_log)
    if errors:
        lines.extend(
            ["", "**Error lines (from log start)**", "```text", *errors, "```"]
        )
    tail = tail_text(build_log, 80)
    if tail:
        lines.extend(["", "**Error log excerpt**", "```text", tail, "```"])
    return "\n".join(lines) + "\n"


def main() -> int:
    app = os.environ["APP_NAME"]
    source = os.environ["SOURCE"]
    source_name = os.environ["SOURCE_NAME"]
    status = os.environ.get("BUILD_STATUS", "unknown")
    run_url = os.environ["RUN_URL"]

    contract_errors = validate_anddea_output(app, source) if status == "success" else []
    if contract_errors:
        status = "failure"
        for error in contract_errors:
            print(f"::error::{error}", file=sys.stderr)

    directory = Path("build-status")
    directory.mkdir(parents=True, exist_ok=True)
    status_path = directory / f"{app}-{source}-build.txt"
    build_log = Path("build.log")
    tail = tail_text(build_log, 80)

    # Load the src build report first: src/__main__ records the exact
    # output_apks it produced there, and that list is authoritative
    # (AO-X-14).  The cwd glob below is only a fallback for flows where
    # src recorded none.
    report_path = Path("build-metadata/build-report.json")
    report_payload: dict | None = None
    report_corrupt = False
    if report_path.is_file():
        try:
            payload = json.loads(report_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as error:
            # HQ-M-10: a corrupt build report must fail loud, never be
            # ignored while a "success" is recorded from a glob.
            print(
                f"::error::Build report {report_path} is corrupt: {error}",
                file=sys.stderr,
            )
            payload = None
            report_corrupt = True
        if isinstance(payload, dict):
            report_payload = payload
        elif payload is not None:
            report_corrupt = True
    if report_corrupt:
        status = "failure"

    # The signed APK's file name cannot be derived from the provenance
    # metadata (apk-sources.json records the BASE apk's name, never the
    # patched output's), so record it explicitly: collect uses these
    # names to attribute the plain-named APK asset on the draft release
    # back to this (app, source).  Without them the release summary
    # reported successful builds as "Failed: UNKNOWN".
    recorded_apks = [
        str(item)
        for item in (report_payload or {}).get("output_apks") or []
        if isinstance(item, str) and item
    ]
    glob_apks = (
        [apk.name for apk in output_apk_candidates(app)]
        if status == "success"
        else []
    )
    if recorded_apks and status == "success":
        if glob_apks and set(glob_apks) != set(recorded_apks):
            print(
                "::warning::Build report's output_apks "
                f"{sorted(recorded_apks)} disagree with the working "
                f"directory glob {sorted(glob_apks)}; recording the "
                "build report's list (AO-X-14).",
                file=sys.stderr,
            )
        output_apks = recorded_apks
    else:
        output_apks = glob_apks
    # HQ-H-09 gate: a build whose report says success_partial /
    # fully_applied=False (a requested patch was not applied) must not
    # be recorded -- or published -- as success.
    gate_errors: list[str] = []
    if status == "success" and report_payload is not None:
        if (
            report_payload.get("lifecycle_status") == "success_partial"
            or report_payload.get("fully_applied") is False
        ):
            gate_errors.append(
                "build report is success_partial / not fully applied; "
                "refusing to record it as success"
            )
    # HQ-H-07 / HQ-M-13: verify handover digests and re-verify the
    # recorded outputs' identity before anything is published.
    if status == "success":
        gate_errors.extend(verify_handover_digests())
        gate_errors.extend(reverify_output_identity(recorded_apks))
    if gate_errors:
        status = "failure"
        for error in gate_errors:
            print(f"::error::{error}", file=sys.stderr)
    # Structured error code (W2-65): the src build report records the
    # BuildFailure category as error_category; carrying it into the
    # status payload lets reporters and run summaries aggregate by
    # machine-readable code instead of scraping prose. An artifact
    # contract failure has no src report category — it is an output
    # validation failure by construction.
    category = None
    if report_payload is not None:
        raw_category = (
            report_payload.get("error_category") or report_payload.get("category")
        )
        if isinstance(raw_category, str) and re.fullmatch(
            r"[A-Z][A-Z0-9_]*", raw_category.strip()
        ):
            category = raw_category.strip()
    if contract_errors and category is None:
        category = "APK_VALIDATION_FAILED"
    if gate_errors and category is None:
        category = "PATCH_APPLY_FAILED"
    if report_corrupt and category is None:
        category = "BUILD_REPORT_CORRUPT"
    fields = [
        f"app={app}",
        f"source={source}",
        f"source_name={source_name}",
        "phase=Patch",
        f"status={status}",
        *([f"category={category}"] if status == "failure" and category else []),
        f"run={run_url}",
        *[f"apk={name}" for name in output_apks],
    ]
    if contract_errors:
        fields.extend(["", "artifact_contract_errors<<EOF", *contract_errors, "EOF"])
    if gate_errors:
        fields.extend(["", "gate_errors<<EOF", *gate_errors, "EOF"])
    if tail:
        fields.extend(["", "traceback_or_error_tail<<EOF", tail, "EOF"])
    errors = error_lines(build_log)
    if errors:
        fields.extend(["", "error_lines<<EOF", *errors, "EOF"])
    # FC-H-02 / HQ-M-69 final guard: the whole payload passes the
    # shared redactor at creation, so no field added later can leak
    # a credential shape even if its producer forgot to redact.
    status_body = redact_secrets("\n".join(fields) + "\n")
    write_text_atomic(status_path, status_body)

    report: dict | None = None
    if report_payload is not None:
        report = enrich_report(report_payload, build_log)
        if status != "success":
            # The src report's own status stays "success" for a
            # success_partial build (lifecycle_status carries the
            # partial marker), and every downstream consumer keys
            # publishability off report["status"] alone.  Leaving it
            # "success" here made check_release_assets expect the
            # withheld partial APK in release-apks and refuse the
            # whole release as "missing" (2026-12-11 front run
            # 48623970430 tail audit: youtube/youtube-music partial
            # legs).  The recorded report must agree with the status
            # text this leg publishes.
            report["status"] = "failure"
            if category and not report.get("error_category"):
                report["error_category"] = category
        if output_apks:
            report["output_apks"] = output_apks
        if contract_errors:
            report["feature_failures"] = list(report.get("feature_failures") or []) + [
                {"name": "Anddea custom icon artifact contract", "reason": error}
                for error in contract_errors
            ]
        write_text_atomic(
            directory / f"{app}-{source}.json",
            redact_secrets(json.dumps(report, ensure_ascii=False, indent=2) + "\n"),
        )

    summary = os.getenv("GITHUB_STEP_SUMMARY")
    if summary:
        with Path(summary).open("a", encoding="utf-8") as handle:
            handle.write(status_body)
            if contract_errors:
                handle.write("\n### Artifact contract failure\n")
                handle.writelines(f"- {error}\n" for error in contract_errors)
            handle.write(patch_summary(report, build_log))
    return 1 if (contract_errors or gate_errors or report_corrupt) else 0


if __name__ == "__main__":
    raise SystemExit(main())
