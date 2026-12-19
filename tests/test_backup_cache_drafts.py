"""Tests for scripts/backup_cache_drafts.py (R7-B-04).

The backup mirrors the two cache drafts and the code to a private
repository on a different account.  These tests substitute a fake
`gh` (an in-memory release store keyed by repo+tag) at the script's
``run_gh`` seam, and a local bare repository for the code mirror, so
nothing here touches the network or the real `gh` binary.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml

from scripts import backup_cache_drafts as backup

HOME = "almeki876/Morphe-AutoBuilds"
BACKUP = "other-account/private-backup"
TAG = backup.CACHE_DRAFT_TAGS[0]
TAG2 = backup.CACHE_DRAFT_TAGS[1]

ROOT = Path(__file__).resolve().parent.parent


def _completed(command, returncode=0, stdout="", stderr=""):
    return subprocess.CompletedProcess(command, returncode, stdout, stderr)


class FakeGitHub:
    """In-memory `gh` covering exactly the commands the script runs."""

    def __init__(self) -> None:
        # (repo, tag) -> {name: [asset_id, digest, size, content]}
        self.releases: dict[tuple[str, str], dict[str, list]] = {}
        self.rel_ids: dict[tuple[str, str], int] = {}
        self._next_rel_id = 5000
        self._next_asset_id = 9000
        self.uploads: list[tuple[str, str, str]] = []
        self.downloads: list[tuple[str, str, str]] = []
        self.deletes: list[tuple[str, str]] = []
        self.broken_repos: set[str] = set()
        self.transient_upload_failures = 0
        self.inaccessible_repos: set[str] = set()
        self.commands: list[list[str]] = []
        # P-21 failure issue: {number, title, body, state, comments}
        self.issues: list[dict] = []
        self._next_issue_number = 100

    # -- fixture helpers -------------------------------------------------
    def add_asset(self, repo: str, tag: str, name: str, content: bytes):
        release = self._release(repo, tag)
        digest = "sha256:" + hashlib.sha256(content).hexdigest()
        release[name] = [self._asset_id(), digest, len(content), content]

    def _release(self, repo: str, tag: str) -> dict[str, list]:
        key = (repo, tag)
        if key not in self.releases:
            self.releases[key] = {}
            self._next_rel_id += 1
            self.rel_ids[key] = self._next_rel_id
        return self.releases[key]

    def _asset_id(self) -> int:
        self._next_asset_id += 1
        return self._next_asset_id

    def records(self, repo: str, tag: str) -> dict[str, tuple[str, int]]:
        return {
            name: (entry[1], entry[2])
            for name, entry in self.releases.get((repo, tag), {}).items()
        }

    # -- the run_gh seam ---------------------------------------------------
    def run(self, command, *, token=None, timeout=300):
        self.commands.append(list(command))
        mentioned = [
            part.split("/")[1] + "/" + part.split("/")[2]
            for part in command
            if part.startswith("repos/") and part.count("/") >= 2
        ]
        if "--repo" in command:
            mentioned.append(command[command.index("--repo") + 1])
        if any(repo in self.inaccessible_repos for repo in mentioned):
            return _completed(command, 1, "", "gh: Not Found (HTTP 404)")
        if any(repo in self.broken_repos for repo in mentioned):
            return _completed(command, 1, "", "HTTP 500: Server Error")
        if command[:2] == ["gh", "api"] and command[-2:] == ["--jq", ".full_name"]:
            return _completed(command, 0, mentioned[0] + "\n")

        if command[:3] == ["gh", "label", "create"]:
            return _completed(command, 0)
        if command[:3] == ["gh", "issue", "list"]:
            return _completed(
                command, 0,
                json.dumps([
                    {"number": issue["number"], "title": issue["title"]}
                    for issue in self.issues
                    if issue["state"] == "open"
                ]),
            )
        if command[:3] == ["gh", "issue", "create"]:
            self._next_issue_number += 1
            body = Path(
                command[command.index("--body-file") + 1]
            ).read_text(encoding="utf-8")
            self.issues.append({
                "number": self._next_issue_number,
                "title": command[command.index("--title") + 1],
                "body": body,
                "state": "open",
                "comments": [],
            })
            return _completed(command, 0)
        if command[:3] in (["gh", "issue", "comment"],
                           ["gh", "issue", "close"]):
            number = int(command[3])
            issue = next(
                (i for i in self.issues if i["number"] == number), None
            )
            if issue is None:
                return _completed(command, 1, "", "issue not found")
            if command[2] == "comment":
                issue["comments"].append(Path(
                    command[command.index("--body-file") + 1]
                ).read_text(encoding="utf-8"))
            else:
                issue["state"] = "closed"
                issue["comments"].append(
                    command[command.index("--comment") + 1]
                )
            return _completed(command, 0)

        if command[:2] == ["gh", "api"] and command[-2:] == ["--jq", ".id"]:
            repo_tag = command[2].removeprefix("repos/").removesuffix(
                ""
            )
            repo = repo_tag.split("/releases/tags/")[0]
            tag = repo_tag.split("/releases/tags/")[1]
            # Real GitHub behavior (verified 2026-12-10 against the
            # live cache drafts): the by-tag endpoint answers 404
            # for DRAFTS even though they exist.  Every release in
            # this store is a draft, so this always 404s and the
            # script must resolve through the releases list.
            return _completed(command, 1, "", "gh: Not Found (HTTP 404)")

        if command[:3] == ["gh", "api", "--paginate"]:
            path = command[3]
            if "/assets?" not in path:
                # Releases list (drafts visible): TSV id/tag lines.
                repo = path.removeprefix("repos/").split("/releases?")[0]
                lines = [
                    f"{rel_id}\t{tag}"
                    for (r, tag), rel_id in sorted(self.rel_ids.items())
                    if r == repo
                ]
                return _completed(command, 0, "\n".join(lines) + "\n")
            rel_id = int(path.split("/releases/")[1].split("/")[0])
            key = next(k for k, v in self.rel_ids.items() if v == rel_id)
            lines = [
                f"{entry[0]}\t{name}\t{entry[1]}\t{entry[2]}"
                for name, entry in sorted(self.releases[key].items())
            ]
            return _completed(command, 0, "\n".join(lines) + "\n")

        if command[:4] == ["gh", "api", "-X", "DELETE"]:
            path = command[4]
            repo = path.split("/")[1] + "/" + path.split("/")[2]
            asset_id = int(path.rsplit("/", 1)[1])
            for (r, tag), release in self.releases.items():
                if r != repo:
                    continue
                for name, entry in list(release.items()):
                    if entry[0] == asset_id:
                        del release[name]
                        self.deletes.append((repo, name))
                        return _completed(command, 0)
            return _completed(command, 1, "", "gh: Not Found (HTTP 404)")

        if command[:3] == ["gh", "release", "create"]:
            tag = command[3]
            repo = command[command.index("--repo") + 1]
            if (repo, tag) in self.rel_ids:
                return _completed(command, 1, "", "already exists")
            self._release(repo, tag)
            return _completed(command, 0)

        if command[:3] == ["gh", "release", "download"]:
            raise AssertionError(
                "download by tag must not be used for drafts: "
                f"{command}"
            )

        if command[:3] == ["gh", "release", "upload"]:
            if self.transient_upload_failures > 0:
                self.transient_upload_failures -= 1
                return _completed(
                    command, 1, "",
                    "HTTP 408: Upload body timed out due to inactivity",
                )
            tag = command[3]
            path = Path(command[4])
            repo = command[command.index("--repo") + 1]
            self.add_asset(repo, tag, path.name, path.read_bytes())
            self.uploads.append((repo, tag, path.name))
            return _completed(command, 0)

        raise AssertionError(f"unexpected gh command: {command}")

    def run_to_file(self, command, *, token=None, destination=None,
                    timeout=300):
        """The run_gh_to_file seam: asset-by-id octet-stream GET."""
        self.commands.append(list(command))
        path = command[2]
        repo = path.split("/")[1] + "/" + path.split("/")[2]
        if repo in self.broken_repos:
            return _completed(command, 1, "", "HTTP 500: Server Error")
        assert command[:2] == ["gh", "api"], command
        assert "/releases/assets/" in path, command
        assert "Accept: application/octet-stream" in command, command
        asset_id = int(path.rsplit("/", 1)[1])
        for (r, tag), release in self.releases.items():
            if r != repo:
                continue
            for name, entry in release.items():
                if entry[0] == asset_id:
                    destination.write_bytes(entry[3])
                    self.downloads.append((repo, tag, name))
                    return _completed(command, 0)
        return _completed(command, 1, "", "gh: Not Found (HTTP 404)")


def _env(**overrides):
    env = {
        "GH_TOKEN": "home-token",
        "BACKUP_REPO_TOKEN": "backup-token",
        "BACKUP_REPO": BACKUP,
    }
    env.update(overrides)
    return mock.patch.dict(os.environ, env, clear=False)


class PlanChangesTests(unittest.TestCase):
    def test_digest_difference_and_stale(self):
        def rec(asset_id, name, digest, size):
            return backup.AssetRecord(asset_id, name, digest, size)

        source = [
            rec(1, "a", "sha256:x", 10),
            rec(2, "b", "sha256:new", 20),
            rec(3, "c", "sha256:z", 30),
        ]
        dest = [
            rec(4, "a", "sha256:x", 10),
            rec(5, "b", "sha256:old", 20),
            rec(6, "d", "sha256:w", 40),
        ]
        copy, delete = backup.plan_changes(source, dest)
        self.assertEqual(copy, ["b", "c"])
        self.assertEqual([r.name for r in delete], ["d"])

    def test_size_fallback_when_digest_missing(self):
        def rec(asset_id, name, digest, size):
            return backup.AssetRecord(asset_id, name, digest, size)

        source = [rec(1, "a", "", 10), rec(2, "b", "", 20)]
        dest = [rec(3, "a", "", 10), rec(4, "b", "", 99)]
        copy, delete = backup.plan_changes(source, dest)
        self.assertEqual(copy, ["b"])
        self.assertEqual(delete, [])


class BackupSyncTests(unittest.TestCase):
    def setUp(self):
        self.fake = FakeGitHub()
        patcher = mock.patch.object(backup, "run_gh", self.fake.run)
        patcher.start()
        self.addCleanup(patcher.stop)
        patcher2 = mock.patch.object(
            backup, "run_gh_to_file", self.fake.run_to_file
        )
        patcher2.start()
        self.addCleanup(patcher2.stop)

    def test_backup_uploads_only_changed_assets(self):
        self.fake.add_asset(HOME, TAG, "same.apk", b"same")
        self.fake.add_asset(HOME, TAG, "changed.apk", b"new-bytes")
        self.fake.add_asset(HOME, TAG, "fresh.apk", b"fresh")
        self.fake.add_asset(BACKUP, TAG, "same.apk", b"same")
        self.fake.add_asset(BACKUP, TAG, "changed.apk", b"old-bytes")
        self.fake.add_asset(BACKUP, TAG, "stale.apk", b"stale")
        self.fake.add_asset(HOME, TAG2, "bundle.mpp", b"bundle")

        with _env():
            result = backup.main(["--repo", HOME, "--skip-code"])

        self.assertEqual(result, 0)
        uploaded = {
            name for _, tag, name in self.fake.uploads
            if tag != backup.STATE_TAG
        }
        self.assertEqual(uploaded, {"changed.apk", "fresh.apk", "bundle.mpp"})
        # P-21: the run also records its state in the backup repo.
        self.assertIn(
            backup.STATE_ASSET,
            self.fake.records(BACKUP, backup.STATE_TAG),
        )
        self.assertEqual(self.fake.issues, [])
        downloaded = {name for _, _, name in self.fake.downloads}
        self.assertEqual(downloaded, uploaded)
        self.assertEqual(
            {name for _, name in self.fake.deletes}, {"stale.apk"}
        )
        self.assertEqual(self.fake.records(BACKUP, TAG),
                         self.fake.records(HOME, TAG))
        self.assertEqual(self.fake.records(BACKUP, TAG2),
                         self.fake.records(HOME, TAG2))

    def test_transient_upload_failure_is_retried(self):
        # 2026-12-19 run 50463013728: one asset upload hit an HTTP
        # 408 inactivity timeout and failed the whole component.
        self.fake.add_asset(HOME, TAG, "a.apk", b"a")
        self.fake.add_asset(HOME, TAG2, "bundle.mpp", b"bundle")
        self.fake.transient_upload_failures = 2
        with _env(), mock.patch.object(
            backup.time, "sleep", lambda _s: None
        ):
            result = backup.main(["--repo", HOME, "--skip-code"])
        self.assertEqual(result, 0)
        self.assertEqual(self.fake.records(BACKUP, TAG),
                         self.fake.records(HOME, TAG))
        self.assertEqual(self.fake.records(BACKUP, TAG2),
                         self.fake.records(HOME, TAG2))

    def test_backup_failure_surfaces_when_backup_repo_errors(self):
        # P-21: this used to warn and exit 0 (fail-soft).
        self.fake.add_asset(HOME, TAG, "a.apk", b"a")
        self.fake.broken_repos.add(BACKUP)
        with _env():
            result = backup.main(["--repo", HOME, "--skip-code"])
        self.assertEqual(result, 1)
        self.assertEqual(self.fake.uploads, [])
        self.assertEqual(len(self.fake.issues), 1)
        self.assertEqual(self.fake.issues[0]["title"],
                         backup.ISSUE_TITLE)
        self.assertEqual(self.fake.issues[0]["state"], "open")

    def test_backup_failure_surfaces_when_home_repo_errors(self):
        self.fake.broken_repos.add(HOME)
        with _env():
            result = backup.main(["--repo", HOME, "--skip-code"])
        self.assertEqual(result, 1)

    def test_backup_without_token_is_a_config_error(self):
        # P-21: a missing/expired token used to skip silently.
        self.fake.add_asset(HOME, TAG, "a.apk", b"a")
        env = {"GH_TOKEN": "home-token", "BACKUP_REPO": BACKUP}
        with mock.patch.dict(os.environ, env, clear=False):
            os.environ.pop("BACKUP_REPO_TOKEN", None)
            os.environ.pop("PAT", None)
            result = backup.main(["--repo", HOME, "--skip-code"])
        self.assertEqual(result, 2)
        self.assertEqual(self.fake.uploads, [])
        self.assertEqual(self.fake.records(BACKUP, TAG), {})
        self.assertEqual(len(self.fake.issues), 1)
        self.assertIn("BACKUP_REPO_TOKEN",
                      self.fake.issues[0]["body"])

    def test_backup_without_destination_is_a_config_error(self):
        self.fake.add_asset(HOME, TAG, "a.apk", b"a")
        with _env():
            os.environ.pop("BACKUP_REPO", None)
            result = backup.main(["--repo", HOME, "--skip-code"])
        self.assertEqual(result, 2)
        self.assertEqual(self.fake.uploads, [])
        self.assertIn("BACKUP_REPO", self.fake.issues[0]["body"])

    def test_scrub_masks_destination_and_repo_name(self):
        text = f"failed for {BACKUP} ({BACKUP.split('/')[1]})"
        scrubbed = backup._scrub(text, BACKUP)
        self.assertNotIn(BACKUP, scrubbed)
        self.assertNotIn(BACKUP.split("/")[1], scrubbed)


class DraftResolutionTests(unittest.TestCase):
    """Latent #3: download-by-tag against drafts + silent-empty.

    The fake models the real 404-by-tag behavior, so every sync
    above already proves list resolution; these pin the download
    leg and the empty-source refusal explicitly.
    """

    def setUp(self):
        self.fake = FakeGitHub()
        for target, fake in (
            ("run_gh", self.fake.run),
            ("run_gh_to_file", self.fake.run_to_file),
        ):
            patcher = mock.patch.object(backup, target, fake)
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_downloads_go_by_asset_id_never_by_tag(self):
        self.fake.add_asset(HOME, TAG, "a.apk", b"aaa")
        stats = backup.sync_draft(
            HOME, BACKUP, TAG, source_token="t", dest_token="t"
        )
        self.assertEqual(stats.copied, ["a.apk"])
        self.assertEqual(self.fake.downloads, [(HOME, TAG, "a.apk")])
        self.assertFalse(
            any(
                cmd[:3] == ["gh", "release", "download"]
                for cmd in self.fake.commands
            )
        )
        self.assertTrue(
            any(
                "/releases/assets/" in part
                for cmd in self.fake.commands
                for part in cmd
            )
        )

    def test_empty_source_refuses_to_wipe_backup(self):
        # Source draft exists but lists no assets; dest holds the
        # only copy.  Mirroring must refuse, not delete everything
        # and report success.
        self.fake._release(HOME, TAG)
        self.fake.add_asset(BACKUP, TAG, "only.apk", b"only-copy")
        with self.assertRaises(backup.BackupError):
            backup.sync_draft(
                HOME, BACKUP, TAG, source_token="t", dest_token="t"
            )
        self.assertEqual(self.fake.deletes, [])
        self.assertIn("only.apk", self.fake.records(BACKUP, TAG))

    def test_download_size_mismatch_fails_loud_and_leaves_no_file(self):
        self.fake.add_asset(HOME, TAG, "a.apk", b"aaa")
        record = backup.list_records(HOME, TAG, "t")[0]
        truncated = backup.AssetRecord(
            record.asset_id, record.name, record.digest,
            record.size + 10,
        )
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(backup.BackupError):
                backup._download_asset(
                    HOME, TAG, truncated, Path(tmp), "t"
                )
            self.assertEqual(list(Path(tmp).iterdir()), [])


class RestoreTests(unittest.TestCase):
    def setUp(self):
        self.fake = FakeGitHub()
        patcher = mock.patch.object(backup, "run_gh", self.fake.run)
        patcher.start()
        self.addCleanup(patcher.stop)
        patcher2 = mock.patch.object(
            backup, "run_gh_to_file", self.fake.run_to_file
        )
        patcher2.start()
        self.addCleanup(patcher2.stop)

    def test_restore_round_trip(self):
        self.fake.add_asset(BACKUP, TAG, "base.apk", b"base-bytes")
        self.fake.add_asset(BACKUP, TAG2, "bundle.mpp", b"bundle")
        with _env():
            result = backup.main(["--repo", HOME, "--restore"])
        self.assertEqual(result, 0)
        self.assertEqual(self.fake.records(HOME, TAG),
                         self.fake.records(BACKUP, TAG))
        self.assertEqual(self.fake.records(HOME, TAG2),
                         self.fake.records(BACKUP, TAG2))

    def test_restore_failure_is_loud(self):
        self.fake.broken_repos.add(BACKUP)
        with _env():
            result = backup.main(["--repo", HOME, "--restore"])
        self.assertEqual(result, 1)


def _git(cwd: Path, *args: str) -> str:
    completed = subprocess.run(
        ["git", "-C", str(cwd), *args],
        check=True, text=True, capture_output=True,
    )
    return completed.stdout.strip()


class CodeMirrorTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name) / "work"
        self.bare = Path(tmp.name) / "bare.git"
        self.work.mkdir()
        _git(self.work, "init", "-b", "main")
        _git(self.work, "config", "user.email", "test@example.invalid")
        _git(self.work, "config", "user.name", "Backup Test")
        (self.work / "file.txt").write_text("one\n")
        _git(self.work, "add", "file.txt")
        _git(self.work, "commit", "-m", "one")
        _git(self.work.parent, "init", "--bare", str(self.bare))

    def _bare_head(self) -> str:
        return _git(
            self.bare, "rev-parse", f"refs/heads/{backup.BACKUP_BRANCH}"
        )

    def test_mirror_pushes_and_fast_forwards(self):
        backup.mirror_code(self.work, str(self.bare))
        self.assertEqual(self._bare_head(), _git(self.work, "rev-parse", "HEAD"))
        (self.work / "file.txt").write_text("two\n")
        _git(self.work, "commit", "-am", "two")
        backup.mirror_code(self.work, str(self.bare))
        self.assertEqual(self._bare_head(), _git(self.work, "rev-parse", "HEAD"))

    def test_mirror_refuses_non_fast_forward(self):
        backup.mirror_code(self.work, str(self.bare))
        (self.work / "file.txt").write_text("rewritten\n")
        _git(self.work, "commit", "--amend", "-am", "rewritten")
        with self.assertRaises(backup.BackupError):
            backup.mirror_code(self.work, str(self.bare))

    def test_main_code_only_with_local_remote(self):
        with _env(BACKUP_GIT_REMOTE=str(self.bare)):
            result = backup.main(
                ["--repo", HOME, "--skip-caches",
                 "--no-remote-state", "--no-issue",
                 "--checkout", str(self.work)]
            )
        self.assertEqual(result, 0)
        self.assertEqual(self._bare_head(), _git(self.work, "rev-parse", "HEAD"))


class RegistryAndWiringTests(unittest.TestCase):
    def test_cache_tags_match_cache_policy_registry(self):
        from src import cache_policy

        self.assertEqual(
            set(backup.CACHE_DRAFT_TAGS),
            {
                cache_policy.CACHE_DRAFTS["base-apk"].tag,
                cache_policy.CACHE_DRAFTS["patch-bundle"].tag,
            },
        )
        self.assertFalse(hasattr(backup, "DEFAULT_BACKUP_REPO"))

    def test_operations_job_is_scheduled_and_pat_authenticated(self):
        doc = yaml.safe_load(
            (ROOT / ".github/workflows/operations.yml").read_text(
                encoding="utf-8"
            )
        )
        on = doc.get("on", doc.get(True, {}))
        options = on["workflow_dispatch"]["inputs"]["task"]["options"]
        self.assertIn("backup-repository", options)
        job = doc["jobs"]["backup-repository"]
        self.assertIn("schedule", job["if"])
        self.assertIn("timeout-minutes", job)
        steps = [s for s in job["steps"] if "backup_cache_drafts" in
                 str(s.get("run", ""))]
        self.assertEqual(len(steps), 1)
        self.assertEqual(
            steps[0]["env"]["BACKUP_REPO_TOKEN"], "${{ secrets.PAT }}"
        )
        self.assertEqual(
            steps[0]["env"]["BACKUP_REPO"], "${{ secrets.BACKUP_REPO }}"
        )
        # P-21: the script files/closes the failure issue itself.
        self.assertEqual(job["permissions"]["issues"], "write")
        # Draft releases are invisible to read-only tokens; the
        # job must hold contents: write or the source drafts look
        # nonexistent (2026-12-17 backup failures).
        self.assertEqual(job["permissions"]["contents"], "write")
        # The local state file was never persisted by the workflow;
        # remote state in the backup repo is the record.
        self.assertNotIn("--state-file", steps[0]["run"])


class AccessPreflightTests(unittest.TestCase):
    """2026-12-17: inaccessible backup repo must be named as a
    secret/access problem, not as missing cache drafts."""

    def setUp(self):
        self.fake = FakeGitHub()
        for target, fake in (
            ("run_gh", self.fake.run),
            ("run_gh_to_file", self.fake.run_to_file),
        ):
            patcher = mock.patch.object(backup, target, fake)
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_inaccessible_backup_repo_names_secret_check(self):
        self.fake.add_asset(HOME, TAG, "a.apk", b"a")
        self.fake.add_asset(HOME, TAG2, "b.mpp", b"b")
        self.fake.inaccessible_repos.add(BACKUP)
        with _env():
            result = backup.main(["--repo", HOME])
        self.assertEqual(result, 1)
        self.assertEqual(len(self.fake.issues), 1)
        body = self.fake.issues[0]["body"]
        self.assertIn("backup destination access", body)
        self.assertIn("Cannot access the backup destination", body)
        self.assertIn("secret", body)
        self.assertNotIn("does not exist", body)

    def test_release_list_failure_is_loud_not_missing(self):
        self.fake.broken_repos.add(HOME)
        with self.assertRaises(backup.BackupError) as caught:
            backup.list_records(HOME, TAG, "t")
        self.assertNotIn("does not exist", str(caught.exception))

    def test_child_env_carries_only_the_call_token(self):
        with mock.patch.dict(
            os.environ,
            {"BACKUP_REPO_TOKEN": "pat", "PAT": "pat",
             "GITHUB_TOKEN": "g", "GH_TOKEN": "ambient"},
            clear=False,
        ):
            env = backup._child_env("home-token")
        self.assertEqual(env["GH_TOKEN"], "home-token")
        self.assertNotIn("BACKUP_REPO_TOKEN", env)
        self.assertNotIn("PAT", env)
        self.assertNotIn("GITHUB_TOKEN", env)

    def test_verify_mirror_detects_incomplete_backup(self):
        self.fake.add_asset(HOME, TAG, "a.apk", b"aaa")
        source = backup.list_records(HOME, TAG, "t")
        with self.assertRaises(backup.BackupError):
            backup._verify_mirror(source, BACKUP, TAG, "t")


if __name__ == "__main__":
    unittest.main()
