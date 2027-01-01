"""PDCA batch 3: resume-from-draft end-to-end and unit tests.

The E2E tests drive the real resume step sequence (collect ->
prepare -> merge VT reports -> check assets -> create release)
as subprocesses against a fake ``gh`` executable holding a draft
release in a state directory.  No real GitHub API is touched.
They pin P-08 (expected-set derivation activating the VT
fail-closed matrix union on resume, bound targetCommitish, real
notes required), P-09 (stripped-draft recovery before the gate),
and P-25 (pre-bundle drafts fail naming the cause).  The unit
tests pin P-10 (published-resume VT re-verification), P-24
(build-status bundle download skip), P-27 (asset-listing
freshness retry), P-89 (inspection-evidence wiring), and the
P-02 excluded-pair hand-off producer.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from scripts import (
    check_release_assets,
    create_release,
    draft_release,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
TAG = "2026.12.15.1200"
REPOSITORY = "owner/repo"
TARGET_SHA = "a" * 40

FAKE_GH = r'''#!/usr/bin/env python3
"""Fake gh: one release held in $FAKE_GH_STATE (state.json + assets/)."""
import fcntl
import hashlib
import json
import os
import shutil
import sys
from pathlib import Path

STATE_DIR = Path(os.environ["FAKE_GH_STATE"])
ASSETS_DIR = STATE_DIR / "assets"


def load():
    return json.loads((STATE_DIR / "state.json").read_text())


def save(state):
    (STATE_DIR / "state.json").write_text(json.dumps(state))


def asset_rows(state):
    rows = []
    for name, record in sorted(state["assets"].items()):
        data = (ASSETS_DIR / str(record["id"])).read_bytes()
        rows.append({
            "id": record["id"],
            "name": name,
            "size": len(data),
            "created_at": "2026-12-15T00:00:00Z",
            "state": "uploaded",
            "digest": "sha256:" + hashlib.sha256(data).hexdigest(),
        })
    return rows


def fail(message):
    print(message, file=sys.stderr)
    return 1


def main(argv):
    ASSETS_DIR.mkdir(parents=True, exist_ok=True)
    lock_handle = (STATE_DIR / "lock").open("w")
    fcntl.flock(lock_handle, fcntl.LOCK_EX)
    state = load()
    args = argv[1:]
    if args[:2] == ["api", "rate_limit"]:
        print(json.dumps({"resources": {"core": {
            "remaining": 4999, "reset": 4102444800}}}))
        return 0
    if args[:3] == ["release", "view", state["tag"]]:
        if state["draft"]:
            return fail("release not found")
        print(json.dumps({
            "isDraft": False,
            "tagName": state["tag"],
            "body": state.get("body", ""),
            "assets": [
                {"name": r["name"], "size": r["size"],
                 "createdAt": r["created_at"], "state": r["state"]}
                for r in asset_rows(state)
            ],
        }))
        return 0
    if args[:3] == ["release", "upload", state["tag"]]:
        files = []
        index = 3
        while index < len(args):
            if args[index] in ("--repo",):
                index += 2
            elif args[index].startswith("--"):
                index += 1
            else:
                files.append(args[index])
                index += 1
        for item in files:
            path = Path(item)
            name = path.name
            if name in state["assets"]:
                record = state["assets"][name]
            else:
                record = {"id": state["next_id"]}
                state["next_id"] += 1
                state["assets"][name] = record
            shutil.copy2(path, ASSETS_DIR / str(record["id"]))
        save(state)
        return 0
    if args[:3] == ["release", "edit", state["tag"]]:
        index = 3
        while index < len(args):
            if args[index] == "--title":
                state["title"] = args[index + 1]
                index += 2
            elif args[index] == "--notes-file":
                state["notes"] = Path(args[index + 1]).read_text()
                index += 2
            elif args[index] == "--draft=false":
                state["draft"] = False
                index += 1
            elif args[index] == "--repo":
                index += 2
            else:
                index += 1
        save(state)
        return 0
    if args[:3] == ["release", "download", state["tag"]]:
        if state["draft"]:
            return fail("release not found")
        pattern = args[args.index("--pattern") + 1]
        directory = Path(args[args.index("--dir") + 1])
        record = state["assets"].get(pattern)
        if record is None:
            return fail("no asset matches")
        directory.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ASSETS_DIR / str(record["id"]), directory / pattern)
        return 0
    if args[:3] == ["release", "delete-asset", state["tag"]]:
        name = args[3]
        record = state["assets"].pop(name, None)
        if record is None:
            return fail("asset not found")
        (ASSETS_DIR / str(record["id"])).unlink(missing_ok=True)
        save(state)
        return 0
    if args and args[0] == "api":
        rest = args[1:]
        jq = ""
        if "--jq" in rest:
            jq = rest[rest.index("--jq") + 1]
        endpoints = [a for a in rest if a.startswith("repos/")]
        endpoint = endpoints[0] if endpoints else ""
        if endpoint.endswith("/releases?per_page=100&page=1") or \
                "/releases?per_page=100" in endpoint:
            print(json.dumps({
                "id": 1, "tag_name": state["tag"],
                "draft": state["draft"],
            }))
            return 0
        if endpoint.endswith(f"/releases/tags/{state['tag']}"):
            if state["draft"]:
                return fail("Not Found (HTTP 404)")
            print("1")
            return 0
        if endpoint.endswith("/releases/1/assets?per_page=100"):
            for row in asset_rows(state):
                print("\t".join([
                    str(row["id"]), row["name"], row["digest"],
                    row["state"], str(row["size"]),
                ]))
            return 0
        if endpoint.endswith("/releases/1"):
            if "target_commitish" in jq:
                print(state.get("target", ""))
            elif jq.strip().startswith(".body"):
                print(state.get("body", ""))
            else:
                print(json.dumps({
                    "id": 1,
                    "tag_name": state["tag"],
                    "draft": state["draft"],
                    "target_commitish": state.get("target", ""),
                    "body": state.get("body", ""),
                    "assets": asset_rows(state),
                }))
            return 0
        if "/releases/assets/" in endpoint:
            asset_id = int(endpoint.rsplit("/", 1)[1])
            name = next(
                (n for n, r in state["assets"].items()
                 if r["id"] == asset_id),
                None,
            )
            if name is None:
                return fail("Not Found (HTTP 404)")
            if "-X" in rest and "DELETE" in rest:
                del state["assets"][name]
                (ASSETS_DIR / str(asset_id)).unlink(missing_ok=True)
                save(state)
                return 0
            sys.stdout.buffer.write(
                (ASSETS_DIR / str(asset_id)).read_bytes()
            )
            return 0
    return fail(f"fake gh: unsupported command {args!r}")


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
'''


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _vt_entry(app: str, source: str, *, verdict: str = "clean",
              malicious: int = 0) -> dict:
    return {
        "file": f"{app}-{source}-arm64-v8a.apk",
        "sha256": _sha(f"base-{app}-{source}".encode()),
        "size": len(f"base-{app}-{source}"),
        "analysis_id": f"analysis-{app}-{source}",
        "verdict": verdict,
        "malicious": malicious,
        "suspicious": 0,
        "harmless": 25,
        "undetected": 45,
        "timeout": 0,
        "failure": 0,
        "unsupported": 0,
        "method": "uploaded",
        "engines": {},
        "permalink": "https://example.invalid/vt",
        "last_analysis_date": int(time.time()),
        "reanalyzed": False,
    }


def _bundle(root: Path, bundle: str, entries) -> bytes:
    paths = []
    for kind, filename, data in entries:
        path = root / bundle / kind / filename
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        paths.append((kind, path))
    destination = root / f"{bundle}.out"
    draft_release.create_transfer_bundle(bundle, paths, destination)
    return destination.read_bytes()


def _leg_assets(
    root: Path,
    app: str,
    source: str,
    *,
    vt_entry: dict | None,
    build_status: str = "success",
) -> dict[str, bytes]:
    """One leg's draft assets in the current 4-asset shape."""
    final = f"{app}-arm64-v8a-{source}-v1.0.apk"
    base = f"{app}-{source}-arm64-v8a.apk"
    vt_chunk = {
        "results": [vt_entry] if vt_entry else [],
        "failures": [],
        "provenance": {
            "run_id": "4242",
            "run_attempt": "1",
            "release_tag": TAG,
            "scan_started_at": int(time.time()) - 3600,
        },
    }
    manifest = {
        "app_name": app,
        "source": source,
        "path": base,
        "sha256": _sha(f"base-{app}-{source}".encode()),
    }
    assets = {
        draft_release.bundle_asset_name(
            app, source, draft_release.BUNDLE_LEG_META
        ): _bundle(root, draft_release.BUNDLE_LEG_META, [
            (draft_release.KIND_DOWNLOAD_STATUS,
             f"{app}-{source}-download.txt",
             f"app={app}\nsource={source}\nstatus=success\n".encode()),
            (draft_release.KIND_PROVIDER_OUTCOMES,
             f"{app}-{source}.json", b'{"provider": "x"}\n'),
            (draft_release.KIND_BASE_INPUT, "manifest.json",
             json.dumps(manifest).encode()),
            (draft_release.KIND_BASE_INPUT, "origin.json",
             b'{"origin": "test"}\n'),
            (draft_release.KIND_APK_SOURCES, "apk-sources.json",
             json.dumps([{
                 "app_name": app, "patch_source": source,
                 "filename": base,
             }]).encode()),
            (draft_release.KIND_VT_REPORT,
             "virustotal_base_results.json",
             json.dumps(vt_chunk).encode()),
            (draft_release.KIND_VT_REPORT,
             "virustotal_base_results.md", b"# vt\n"),
        ]),
        draft_release.transfer_asset_name(
            draft_release.KIND_BASE_INPUT, app, source, base
        ): f"base-{app}-{source}".encode(),
        draft_release.bundle_asset_name(
            app, source, draft_release.BUNDLE_BUILD_STATUS
        ): _bundle(root, draft_release.BUNDLE_BUILD_STATUS, [
            (draft_release.KIND_BUILD_STATUS, f"{app}-{source}-build.txt",
             (
                 f"app={app}\nsource={source}\n"
                 f"status={build_status}\n"
                 + (f"apk={final}\n" if build_status == "success" else "")
             ).encode()),
            (draft_release.KIND_BUILD_STATUS, f"{app}-{source}.json",
             json.dumps({
                 "app_name": app,
                 "source": source,
                 "status": build_status,
                 "output_apks": [final] if build_status == "success" else [],
             }).encode()),
        ]),
    }
    if build_status == "success":
        assets[final] = f"patched-{app}-{source}".encode()
    return assets


class ResumeE2EHarness:
    """A fake-gh draft plus the resume step sequence as subprocesses."""

    def __init__(self, test: unittest.TestCase) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        test.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.workspace = self.root / "workspace"
        self.workspace.mkdir()
        self.state_dir = self.root / "gh-state"
        (self.state_dir / "assets").mkdir(parents=True)
        self.bin_dir = self.root / "bin"
        self.bin_dir.mkdir()
        fake = self.bin_dir / "gh"
        fake.write_text(FAKE_GH, encoding="utf-8")
        fake.chmod(0o755)
        self.env_extra: dict[str, str] = {}
        self._write_state({
            "tag": TAG,
            "draft": True,
            "target": TARGET_SHA,
            "body": "Morphe-Run-Id: 4242\n",
            "title": "",
            "notes": "",
            "next_id": 100,
            "assets": {},
        })

    def _write_state(self, state: dict) -> None:
        (self.state_dir / "state.json").write_text(
            json.dumps(state), encoding="utf-8"
        )

    def state(self) -> dict:
        return json.loads(
            (self.state_dir / "state.json").read_text(encoding="utf-8")
        )

    def set_target(self, target: str) -> None:
        state = self.state()
        state["target"] = target
        self._write_state(state)

    def add_assets(self, assets: dict[str, bytes]) -> None:
        state = self.state()
        for name, data in assets.items():
            record = {"id": state["next_id"]}
            state["next_id"] += 1
            state["assets"][name] = record
            (self.state_dir / "assets" / str(record["id"])).write_bytes(data)
        self._write_state(state)

    def asset_names(self) -> set[str]:
        return set(self.state()["assets"])

    def run_step(
        self, argv: list[str], *, name: str
    ) -> subprocess.CompletedProcess:
        output_file = self.root / f"{name}.output"
        env_file = self.root / f"{name}.env"
        env = {
            "PATH": f"{self.bin_dir}:{os.environ['PATH']}",
            "HOME": str(self.root),
            "PYTHONPATH": str(REPO_ROOT),
            "RELEASE_TAG": TAG,
            "GITHUB_REPOSITORY": REPOSITORY,
            "MORPHE_RESUME_DRAFT": "1",
            "FAKE_GH_STATE": str(self.state_dir),
            "GITHUB_OUTPUT": str(output_file),
            "GITHUB_ENV": str(env_file),
            # Keep the shared asset-table snapshot inside the test
            # workspace, as in a real job workspace.
            "MORPHE_ASSET_TABLE_FILE": str(
                self.workspace / ".asset-table-snapshot.json"
            ),
        }
        env.update(self.env_extra)
        result = subprocess.run(
            [sys.executable, *argv],
            cwd=self.workspace,
            env=env,
            capture_output=True,
            text=True,
            timeout=300,
        )
        # Apply $GITHUB_ENV like the Actions runner: values a step
        # exports (the derived EXPECTED_MATRIX) reach later steps.
        if env_file.is_file():
            for line in env_file.read_text(encoding="utf-8").splitlines():
                if "=" in line:
                    key, value = line.split("=", 1)
                    self.env_extra[key] = value
        return result

    def outputs(self, name: str) -> dict[str, str]:
        path = self.root / f"{name}.output"
        result: dict[str, str] = {}
        if path.is_file():
            for line in path.read_text(encoding="utf-8").splitlines():
                if "=" in line:
                    key, value = line.split("=", 1)
                    result[key] = value
        return result

    def collect(self) -> subprocess.CompletedProcess:
        return self.run_step(
            [
                "-m", "scripts.draft_release", "collect",
                "--root", ".",
                "--only",
                "apks,build-results,vt-chunks,base-manifests,"
                "download-results",
            ],
            name="collect",
        )

    def prepare_and_merge(self) -> None:
        prepare = self.run_step(
            [str(REPO_ROOT / "scripts" / "prepare_release_assets.py")], name="prepare"
        )
        assert prepare.returncode == 0, prepare.stdout + prepare.stderr
        merge = self.run_step(
            [
                str(REPO_ROOT / "scripts" / "merge_virustotal_reports.py"),
                "--directory", "./vt-chunks",
                "--output-json", "virustotal_base_results.json",
                "--output-markdown", "virustotal_base_results.md",
            ],
            name="merge",
        )
        # continue-on-error in the workflow; stripped drafts have
        # no chunks and merge may fail or write an empty report.
        self.merge_result = merge

    def check(self) -> subprocess.CompletedProcess:
        return self.run_step(
            [str(REPO_ROOT / "scripts" / "check_release_assets.py")], name="check"
        )

    def write_notes(self, text: str = "# Release notes\n") -> None:
        (self.workspace / "release_notes.md").write_text(
            text, encoding="utf-8"
        )

    def create(self) -> subprocess.CompletedProcess:
        return self.run_step(
            ["-m", "scripts.create_release"], name="create"
        )


class ResumeDraftE2ETests(unittest.TestCase):
    def test_multi_leg_resume_publishes_clean_excludes_flagged(self) -> None:
        """P-08: derived expected set, VT exclusion, bound target."""
        harness = ResumeE2EHarness(self)
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            assets: dict[str, bytes] = {}
            assets.update(_leg_assets(
                root / "clean", "cleanapp", "src",
                vt_entry=_vt_entry("cleanapp", "src"),
            ))
            assets.update(_leg_assets(
                root / "flagged", "flaggedapp", "src",
                vt_entry=_vt_entry(
                    "flaggedapp", "src",
                    verdict="malicious", malicious=3,
                ),
            ))
            assets.update(_leg_assets(
                root / "failed", "failedapp", "src",
                vt_entry=_vt_entry("failedapp", "src"),
                build_status="failure",
            ))
        harness.add_assets(assets)

        collect = harness.collect()
        self.assertEqual(collect.returncode, 0, collect.stdout + collect.stderr)
        harness.prepare_and_merge()
        check = harness.check()
        self.assertEqual(check.returncode, 0, check.stdout + check.stderr)
        self.assertEqual(harness.outputs("check").get("skip_release"), "false")
        # The check derived the expected set from the draft and
        # exported it; no EXPECTED_MATRIX was set by the caller.
        matrix = json.loads(harness.env_extra["EXPECTED_MATRIX"])
        self.assertEqual(
            {(item["app_name"], item["source"]) for item in matrix},
            {
                ("cleanapp", "src"),
                ("flaggedapp", "src"),
                ("failedapp", "src"),
            },
        )
        # P-02 hand-off: nothing was excluded by the asset check
        # itself (the VT exclusion happens in create), so the
        # explicit hand-off is an empty list, not a missing file.
        hand_off = json.loads(
            (harness.workspace / "excluded-pairs.json").read_text()
        )
        self.assertEqual(hand_off, [])

        harness.write_notes("# Resumed release\n")
        create = harness.create()
        self.assertEqual(create.returncode, 0, create.stdout + create.stderr)
        self.assertNotIn(
            "matrix union is inactive", create.stdout + create.stderr
        )
        state = harness.state()
        self.assertFalse(state["draft"])
        self.assertIn("Resumed release", state["notes"])
        names = harness.asset_names()
        self.assertIn("cleanapp-arm64-v8a-src-v1.0.apk", names)
        self.assertNotIn("flaggedapp-arm64-v8a-src-v1.0.apk", names)
        self.assertFalse(
            any(name.startswith("ci-transfer-") for name in names),
            names,
        )
        for integrity in (
            "SHA256SUMS.txt",
            "virustotal_exclusions.json",
            "virustotal_base_results.json",
        ):
            self.assertIn(integrity, names)

    def test_stripped_draft_recovers_and_publishes(self) -> None:
        """P-09: stripped draft evidence is recovered pre-gate."""
        harness = ResumeE2EHarness(self)
        final = "cleanapp-arm64-v8a-src-v1.0.apk"
        apk_bytes = b"patched-cleanapp-src"
        report = {
            "results": [_vt_entry("cleanapp", "src")],
            "failures": [],
            "provenance": {
                "run_id": "4242", "run_attempt": "1",
                "release_tag": TAG,
                "scan_started_at": int(time.time()) - 3600,
            },
        }
        harness.add_assets({
            final: apk_bytes,
            "SHA256SUMS.txt": f"{_sha(apk_bytes)}  {final}\n".encode(),
            "virustotal_base_results.json": json.dumps(report).encode(),
            "virustotal_base_results.md": b"# vt\n",
            "virustotal_exclusions.json": json.dumps({
                "version": 1, "release_tag": TAG, "exclusions": [],
            }).encode(),
        })
        collect = harness.collect()
        self.assertEqual(collect.returncode, 0, collect.stdout + collect.stderr)
        harness.prepare_and_merge()
        check = harness.check()
        self.assertEqual(check.returncode, 0, check.stdout + check.stderr)
        self.assertEqual(harness.outputs("check").get("skip_release"), "false")
        harness.write_notes()
        create = harness.create()
        self.assertEqual(create.returncode, 0, create.stdout + create.stderr)
        self.assertFalse(harness.state()["draft"])
        self.assertIn(final, harness.asset_names())

    def test_stripped_draft_with_foreign_report_refuses(self) -> None:
        """P-09 negative: provenance mismatch leaves draft intact."""
        harness = ResumeE2EHarness(self)
        final = "cleanapp-arm64-v8a-src-v1.0.apk"
        apk_bytes = b"patched-cleanapp-src"
        report = {
            "results": [_vt_entry("cleanapp", "src")],
            "failures": [],
            "provenance": {
                "run_id": "4242", "run_attempt": "1",
                "release_tag": "2026.01.01.0000",
            },
        }
        harness.add_assets({
            final: apk_bytes,
            "SHA256SUMS.txt": f"{_sha(apk_bytes)}  {final}\n".encode(),
            "virustotal_base_results.json": json.dumps(report).encode(),
            "virustotal_exclusions.json": json.dumps({
                "version": 1, "release_tag": TAG, "exclusions": [],
            }).encode(),
        })
        collect = harness.collect()
        self.assertEqual(collect.returncode, 0, collect.stdout + collect.stderr)
        harness.prepare_and_merge()
        check = harness.check()
        self.assertEqual(check.returncode, 0, check.stdout + check.stderr)
        harness.write_notes()
        create = harness.create()
        self.assertNotEqual(create.returncode, 0)
        self.assertIn(
            "provenance", (create.stdout + create.stderr).lower()
        )
        self.assertTrue(harness.state()["draft"])
        self.assertIn(final, harness.asset_names())

    def test_old_draft_without_build_status_fails_naming_cause(self) -> None:
        """P-25: pre-bundle draft collect names the cause."""
        harness = ResumeE2EHarness(self)
        with tempfile.TemporaryDirectory() as scratch:
            assets = _leg_assets(
                Path(scratch), "cleanapp", "src",
                vt_entry=_vt_entry("cleanapp", "src"),
            )
        build_bundle = draft_release.bundle_asset_name(
            "cleanapp", "src", draft_release.BUNDLE_BUILD_STATUS
        )
        del assets[build_bundle]
        harness.add_assets(assets)
        collect = harness.collect()
        self.assertNotEqual(collect.returncode, 0)
        output = collect.stdout + collect.stderr
        self.assertIn("build-status", output)
        self.assertIn("rebuild", output.lower())
        self.assertTrue(harness.state()["draft"])

    def test_missing_notes_refuses_to_publish(self) -> None:
        """P-08: resume never publishes fallback notes."""
        harness = ResumeE2EHarness(self)
        with tempfile.TemporaryDirectory() as scratch:
            assets = _leg_assets(
                Path(scratch), "cleanapp", "src",
                vt_entry=_vt_entry("cleanapp", "src"),
            )
        harness.add_assets(assets)
        collect = harness.collect()
        self.assertEqual(collect.returncode, 0, collect.stdout + collect.stderr)
        harness.prepare_and_merge()
        check = harness.check()
        self.assertEqual(check.returncode, 0, check.stdout + check.stderr)
        create = harness.create()  # no release_notes.md written
        self.assertNotEqual(create.returncode, 0)
        self.assertIn(
            "release_notes.md", create.stdout + create.stderr
        )
        self.assertTrue(harness.state()["draft"])

    def test_unbound_target_refuses_to_publish(self) -> None:
        """P-08: a floating targetCommitish is refused by name."""
        harness = ResumeE2EHarness(self)
        harness.set_target("main")
        with tempfile.TemporaryDirectory() as scratch:
            assets = _leg_assets(
                Path(scratch), "cleanapp", "src",
                vt_entry=_vt_entry("cleanapp", "src"),
            )
        harness.add_assets(assets)
        collect = harness.collect()
        self.assertEqual(collect.returncode, 0, collect.stdout + collect.stderr)
        harness.prepare_and_merge()
        check = harness.check()
        self.assertEqual(check.returncode, 0, check.stdout + check.stderr)
        harness.write_notes()
        create = harness.create()
        self.assertNotEqual(create.returncode, 0)
        self.assertIn(
            "not bound to a commit", create.stdout + create.stderr
        )
        self.assertTrue(harness.state()["draft"])
        self.assertIn(
            "cleanapp-arm64-v8a-src-v1.0.apk", harness.asset_names()
        )


class PublishedResumeVtTests(unittest.TestCase):
    """P-10: published resume re-derives the VT decision."""

    APK = "cleanapp-arm64-v8a-src-v1.0.apk"

    def _payloads(self, *, exclusions=None, entry=None):
        return {
            "virustotal_exclusions.json": {
                "version": 1,
                "release_tag": TAG,
                "exclusions": exclusions or [],
            },
            "virustotal_base_results.json": {
                "results": [entry or _vt_entry("cleanapp", "src")],
                "failures": [],
                "provenance": {
                    "run_id": "4242", "run_attempt": "1",
                    "release_tag": TAG,
                    "scan_started_at": int(time.time()) - 3600,
                },
            },
        }

    def test_clean_published_set_verifies(self) -> None:
        excluded = create_release._verify_resume_vt_decision(
            TAG, [self.APK], self._payloads()
        )
        self.assertEqual(excluded, set())

    def test_excluded_pair_in_published_set_refused(self) -> None:
        payloads = self._payloads(exclusions=[{
            "app_name": "cleanapp", "source": "src",
            "apk": self.APK, "verdict": "malicious",
        }])
        with self.assertRaisesRegex(RuntimeError, "withheld"):
            create_release._verify_resume_vt_decision(
                TAG, [self.APK], payloads
            )

    def test_non_clean_verdict_refused(self) -> None:
        payloads = self._payloads(entry=_vt_entry(
            "cleanapp", "src", verdict="malicious", malicious=2
        ))
        with self.assertRaisesRegex(RuntimeError, "does not re-prove"):
            create_release._verify_resume_vt_decision(
                TAG, [self.APK], payloads
            )

    def test_missing_verdict_refused(self) -> None:
        payloads = self._payloads(entry=_vt_entry("otherapp", "src"))
        with self.assertRaisesRegex(RuntimeError, "does not re-prove"):
            create_release._verify_resume_vt_decision(
                TAG, [self.APK], payloads
            )

    def test_foreign_tag_exclusions_refused(self) -> None:
        payloads = self._payloads()
        payloads["virustotal_exclusions.json"]["release_tag"] = "other"
        with self.assertRaisesRegex(RuntimeError, "does not name"):
            create_release._verify_resume_vt_decision(
                TAG, [self.APK], payloads
            )

    def test_optional_cache_and_markdown_not_required(self) -> None:
        # The required set is only what finalization always
        # attaches; a published release without the optional VT
        # cache / Markdown still resumes (PDCA P-10 asymmetry).
        names = [
            self.APK, "SHA256SUMS.txt",
            "virustotal_exclusions.json",
            "virustotal_base_results.json",
        ]
        payloads = self._payloads()

        def fake_download(_tag, _repo, name, dest):
            if name in payloads:
                Path(dest).write_text(
                    json.dumps(payloads[name]), encoding="utf-8"
                )
            else:
                Path(dest).write_text(
                    f"{'a' * 64}  {self.APK}\n", encoding="utf-8"
                )

        with tempfile.TemporaryDirectory() as directory, mock.patch.object(
            draft_release, "list_asset_names", return_value=list(names)
        ), mock.patch.object(
            draft_release, "download_asset", side_effect=fake_download
        ), mock.patch.object(
            draft_release, "list_asset_records",
            return_value=[(self.APK, "sha256:" + "a" * 64)],
        ), mock.patch.object(
            create_release, "_resume_snapshot_persist_inputs",
            return_value=Path(directory) / "persist-inputs",
        ):
            create_release.resume_published_release(TAG, REPOSITORY)


class InspectionEvidenceTests(unittest.TestCase):
    """P-89: only shipping tolerated pairs need real evidence."""

    def _run(self, root: Path, *, report_entries, inspections,
             shipping) -> None:
        report = root / "virustotal_base_results.json"
        report.write_text(json.dumps({
            "results": report_entries,
            "failures": [],
            "provenance": {
                "run_id": "1", "run_attempt": "1",
                "release_tag": TAG,
                "scan_started_at": int(time.time()) - 3600,
            },
        }), encoding="utf-8")
        evidence = root / "virustotal_inspections.json"
        evidence.write_text(json.dumps({
            "release_tag": TAG,
            "inspections": inspections,
        }), encoding="utf-8")
        with mock.patch.object(
            create_release, "VT_REPORT", report
        ), mock.patch.object(
            create_release, "VT_INSPECTIONS", evidence
        ):
            create_release._require_inspection_evidence(TAG, shipping)

    def _tolerated_entry(self, app: str) -> dict:
        entry = _vt_entry(app, "src", verdict="clean-tolerated")
        entry["malicious"] = 1
        entry["engines"] = {
            "Gridinsoft": {
                "category": "malicious",
                "result": "PUP/Android.Generic",
            },
        }
        return entry

    def test_shipping_tolerated_without_evidence_blocks(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(RuntimeError, "inspection"):
                self._run(
                    Path(directory),
                    report_entries=[self._tolerated_entry("shipapp")],
                    inspections=[],
                    shipping=["shipapp-arm64-v8a-src-v1.0.apk"],
                )

    def test_non_shipping_tolerated_without_evidence_passes(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            self._run(
                Path(directory),
                report_entries=[
                    _vt_entry("shipapp", "src"),
                    self._tolerated_entry("withheldapp"),
                ],
                inspections=[],
                shipping=["shipapp-arm64-v8a-src-v1.0.apk"],
            )

    def test_failed_inspection_record_is_not_evidence(self) -> None:
        entry = self._tolerated_entry("shipapp")
        for record in (
            {"file": entry["file"], "sha256": entry["sha256"],
             "tolerated": False, "failed_checks": []},
            {"file": entry["file"], "sha256": entry["sha256"],
             "tolerated": True, "failed_checks": ["engine_count"]},
            {"file": entry["file"], "sha256": entry["sha256"],
             "tolerated": True},
        ):
            with tempfile.TemporaryDirectory() as directory:
                with self.assertRaisesRegex(RuntimeError, "inspection"):
                    self._run(
                        Path(directory),
                        report_entries=[entry],
                        inspections=[record],
                        shipping=["shipapp-arm64-v8a-src-v1.0.apk"],
                    )

    def test_valid_evidence_passes(self) -> None:
        entry = self._tolerated_entry("shipapp")
        with tempfile.TemporaryDirectory() as directory:
            self._run(
                Path(directory),
                report_entries=[entry],
                inspections=[{
                    "file": entry["file"],
                    "sha256": entry["sha256"],
                    "tolerated": True,
                    "failed_checks": [],
                }],
                shipping=["shipapp-arm64-v8a-src-v1.0.apk"],
            )


class CollectSkipAndFreshnessTests(unittest.TestCase):
    """P-24 download skip and P-27 listing freshness retry."""

    def test_complete_local_build_status_skips_bundle_download(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            contents: dict[str, bytes] = {}
            for app in ("appa", "appb"):
                contents.update(_leg_assets(
                    root / app, app, "src",
                    vt_entry=_vt_entry(app, "src"),
                ))
            out = root / "out"
            # Same-run leg-status artifact restore already placed
            # both pairs' build status locally.
            status_dir = out / "build-results"
            status_dir.mkdir(parents=True)
            for app in ("appa", "appb"):
                (status_dir / f"{app}-src.json").write_text(json.dumps({
                    "app_name": app, "source": "src",
                    "status": "success",
                    "output_apks": [f"{app}-arm64-v8a-src-v1.0.apk"],
                }), encoding="utf-8")
                (status_dir / f"{app}-src-build.txt").write_text(
                    f"app={app}\nsource=src\nstatus=success\n"
                    f"apk={app}-arm64-v8a-src-v1.0.apk\n",
                    encoding="utf-8",
                )
            downloaded: list[str] = []

            def fake_download(_tag, _repo, name, destination):
                downloaded.append(name)
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_bytes(contents[name])

            with mock.patch.object(
                draft_release, "list_asset_names",
                return_value=list(contents),
            ), mock.patch.object(
                draft_release, "release_info",
                return_value={"isDraft": True, "assets": []},
            ), mock.patch.object(
                draft_release, "download_asset",
                side_effect=fake_download,
            ):
                draft_release.collect_assets(
                    TAG, REPOSITORY, out,
                    only={"apks", "build-results"},
                )
            build_bundles = [
                name for name in downloaded
                if "build-status" in name
            ]
            # P-24 api-count evidence: 2 legs, 0 build-status
            # bundle downloads (was 1 per leg before the skip).
            self.assertEqual(build_bundles, [])

    def test_incomplete_local_build_status_still_downloads(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            contents = _leg_assets(
                root / "src", "appa", "src",
                vt_entry=_vt_entry("appa", "src"),
            )
            out = root / "out"
            status_dir = out / "build-results"
            status_dir.mkdir(parents=True)
            # JSON without its status text is not complete.
            (status_dir / "appa-src.json").write_text(json.dumps({
                "app_name": "appa", "source": "src",
                "status": "success",
                "output_apks": ["appa-arm64-v8a-src-v1.0.apk"],
            }), encoding="utf-8")
            downloaded: list[str] = []

            def fake_download(_tag, _repo, name, destination):
                downloaded.append(name)
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_bytes(contents[name])

            with mock.patch.object(
                draft_release, "list_asset_names",
                return_value=list(contents),
            ), mock.patch.object(
                draft_release, "release_info",
                return_value={"isDraft": True, "assets": []},
            ), mock.patch.object(
                draft_release, "download_asset",
                side_effect=fake_download,
            ):
                draft_release.collect_assets(
                    TAG, REPOSITORY, out,
                    only={"apks", "build-results"},
                )
            self.assertTrue(
                any("build-status" in name for name in downloaded),
                downloaded,
            )

    def test_stale_snapshot_disagreement_refetches_and_passes(self) -> None:
        # P-27: first view/table pair disagrees (stale snapshot
        # after parallel uploads); fresh listings agree, so the
        # collect must not fail.
        view_calls = {"count": 0}
        table_calls = {"count": 0}

        def fake_info(tag, repository, *, fresh=False):
            view_calls["count"] += 1
            names = ["a.apk"] if view_calls["count"] == 1 else [
                "a.apk", "b.apk",
            ]
            return {
                "isDraft": True,
                "assets": [{"name": name} for name in names],
            }

        def fake_table(tag, repository, *, fresh=False):
            table_calls["count"] += 1
            return [
                {"id": 1, "name": "a.apk", "digest": "",
                 "state": "uploaded", "size": 1},
                {"id": 2, "name": "b.apk", "digest": "",
                 "state": "uploaded", "size": 1},
            ]

        draft_release._RELEASE_INFO_CACHE.clear()
        draft_release._ASSET_TABLE_CACHE.clear()
        with mock.patch.object(
            draft_release, "release_info", side_effect=fake_info
        ), mock.patch.object(
            draft_release, "_paginated_asset_table",
            side_effect=fake_table,
        ):
            rows, degraded = draft_release._cross_checked_asset_rows(
                TAG, REPOSITORY
            )
        self.assertFalse(degraded)
        self.assertEqual({row["name"] for row in rows}, {"a.apk", "b.apk"})
        self.assertGreaterEqual(view_calls["count"], 2)

    def test_persistent_fresh_disagreement_still_fails(self) -> None:
        def fake_info(tag, repository, *, fresh=False):
            return {"isDraft": True, "assets": [{"name": "a.apk"}]}

        def fake_table(tag, repository, *, fresh=False):
            return [
                {"id": 1, "name": "a.apk", "digest": "",
                 "state": "uploaded", "size": 1},
                {"id": 2, "name": "b.apk", "digest": "",
                 "state": "uploaded", "size": 1},
            ]

        with mock.patch.object(
            draft_release, "release_info", side_effect=fake_info
        ), mock.patch.object(
            draft_release, "_paginated_asset_table",
            side_effect=fake_table,
        ):
            with self.assertRaises(draft_release.ReleaseInfoError):
                draft_release._cross_checked_asset_rows(TAG, REPOSITORY)


class ExcludedPairHandOffTests(unittest.TestCase):
    """P-02 producer: check writes, snapshot merges."""

    def test_write_excluded_pairs_format(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "excluded-pairs.json"
            with mock.patch.object(
                check_release_assets, "EXCLUDED_PAIRS_PATH", target
            ):
                check_release_assets.write_excluded_pairs(
                    {("appa", "src"), ("appb", "other")}
                )
            self.assertEqual(json.loads(target.read_text()), [
                {"app_name": "appa", "source": "src"},
                {"app_name": "appb", "source": "other"},
            ])

    def test_snapshot_merges_check_and_vt_exclusions(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            hand_off = root / "excluded-pairs.json"
            hand_off.write_text(json.dumps([
                {"app_name": "unreportedapp", "source": "src"},
            ]), encoding="utf-8")
            exclusions = root / "virustotal_exclusions.json"
            exclusions.write_text(json.dumps({
                "version": 1, "release_tag": TAG,
                "exclusions": [{
                    "app_name": "flaggedapp", "source": "src",
                }],
            }), encoding="utf-8")
            snapshot_dir = root / "persist-inputs"
            with mock.patch.object(
                create_release, "EXCLUDED_PAIRS_PATH", hand_off
            ), mock.patch.object(
                create_release, "EXCLUSIONS_PATH", exclusions
            ), mock.patch.object(
                create_release, "PERSIST_INPUTS_DIR", snapshot_dir
            ):
                create_release._snapshot_excluded_pairs()
            merged = json.loads(
                (snapshot_dir / "excluded-pairs.json").read_text()
            )
            self.assertEqual(merged, [
                {"app_name": "flaggedapp", "source": "src"},
                {"app_name": "unreportedapp", "source": "src"},
            ])

    def test_corrupt_hand_off_fails_snapshot_loudly(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            hand_off = root / "excluded-pairs.json"
            hand_off.write_text("{corrupt", encoding="utf-8")
            with mock.patch.object(
                create_release, "EXCLUDED_PAIRS_PATH", hand_off
            ), mock.patch.object(
                create_release, "PERSIST_INPUTS_DIR",
                root / "persist-inputs",
            ):
                with self.assertRaisesRegex(RuntimeError, "corrupt"):
                    create_release._snapshot_excluded_pairs()

    def test_derive_expected_pairs_from_plain_apk_names(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            pairs = draft_release.derive_expected_pairs(
                ["appa-arm64-v8a-src-v1.0.apk", "SHA256SUMS.txt"],
                Path(directory),
            )
        self.assertEqual(pairs, [("appa", "src")])


if __name__ == "__main__":
    unittest.main()
