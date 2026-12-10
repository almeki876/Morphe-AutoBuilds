import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from src import local_gplaydl_dispenser as local


CLIENT_GO = '''package gplay

import (
\t"net/url"
\t"strings"
)

func (c *Client) Mint(ctx context.Context, account Account, dc DeviceConfig, locale, proxyURL string) (*AuthBundle, error) {
\treturn &AuthBundle{
\t\tDeviceInfoProvider: DeviceInfoProvider{
\t\t\tMccMnc:              "310260",
\t\t},
\t}, nil
}

func (c *Client) exchangeAASToken() {
\tparams := url.Values{
\t\t"device_country":               {"IN"},
\t}
\t_ = params
}

func setDFEHeaders(req *http.Request) {
\th := req.Header
\th.Set("X-DFE-MCCMNC", "21601")
}
'''


class LocalGPlayDlDispenserTests(unittest.TestCase):
    def test_market_patch_is_generic_and_environment_driven(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            checkout = Path(directory)
            path = checkout / "internal" / "gplay" / "client.go"
            path.parent.mkdir(parents=True)
            path.write_text(CLIENT_GO, encoding="utf-8")

            local.patch_upstream_market(checkout)
            patched = path.read_text(encoding="utf-8")

            self.assertIn('envOr("GPLAY_DEVICE_COUNTRY", "IN")', patched)
            self.assertIn('envOr("GPLAY_MCCMNC", "310260")', patched)
            self.assertIn('envOr("GPLAY_MCCMNC", "21601")', patched)
            self.assertIn('envOr("GPLAY_DEFAULT_LOCALE", locale)', patched)
            self.assertIn('out["CellOperator"] = mccmnc[:3]', patched)
            self.assertIn('out["SimOperator"] = mccmnc[3:]', patched)
            self.assertIn('out["TimeZone"] = timezone', patched)
            self.assertNotIn("jp.japanpost", patched)

    def test_stale_upstream_patch_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            checkout = Path(directory)
            path = checkout / "internal" / "gplay" / "client.go"
            path.parent.mkdir(parents=True)
            path.write_text("package gplay\n", encoding="utf-8")

            with self.assertRaisesRegex(RuntimeError, "upstream gplaydl-dispenser changed"):
                local.patch_upstream_market(checkout)

    def test_no_aas_credentials_keeps_hosted_path(self) -> None:
        with mock.patch.dict(
            os.environ,
            {"GPLAY_EMAIL": "", "GPLAYDL_EMAIL": "", "GPLAY_AAS_TOKEN": ""},
            clear=False,
        ):
            self.assertIsNone(local._credentials())

    def test_partial_aas_credentials_fail_instead_of_silent_fallback(self) -> None:
        with mock.patch.dict(
            os.environ,
            {"GPLAY_EMAIL": "example@gmail.com", "GPLAY_AAS_TOKEN": ""},
            clear=False,
        ):
            with self.assertRaisesRegex(RuntimeError, "requires both"):
                local._credentials()

    def test_wait_postgres_final_ignores_init_time_temp_server(self) -> None:
        responses = [
            subprocess.CompletedProcess([], 0, "docker-entrypoint.sh\n", ""),
            subprocess.CompletedProcess([], 0, "postgres\n", ""),
            subprocess.CompletedProcess([], 0, "1\n", ""),
        ]
        with (
            mock.patch.object(local, "_run", side_effect=responses) as run,
            mock.patch.object(local.time, "sleep"),
        ):
            local._wait_postgres_final("db", timeout_seconds=1)

        commands = [call.args[0] for call in run.call_args_list]
        self.assertEqual(commands[0], ["docker", "exec", "db", "cat", "/proc/1/comm"])
        self.assertEqual(commands[1], ["docker", "exec", "db", "cat", "/proc/1/comm"])
        self.assertIn("psql", commands[2])
        self.assertIn("SELECT 1;", commands[2])
        self.assertFalse(any("pg_isready" in command for command in commands))


class DispenserLifecycleTests(unittest.TestCase):
    def test_free_port_is_bindable_and_respects_exclusions(self) -> None:
        import socket as _socket

        port = local._free_port()
        with _socket.socket() as sock:
            sock.bind(("127.0.0.1", port))  # must actually be free
        other = local._free_port(exclude={port})
        self.assertNotEqual(other, port)

    def test_reap_orphaned_dispensers_removes_only_our_leaked_containers(self) -> None:
        listing = subprocess.CompletedProcess(
            [], 0,
            "gplaydl-dispenser-db-111-aaaa\ngplaydl-dispenser-db-222-bbbb\n",
            "",
        )
        ok = subprocess.CompletedProcess([], 0, "", "")
        with mock.patch.object(local, "_run", side_effect=[listing, ok]) as run:
            removed = local._reap_orphaned_dispensers(
                exclude={"gplaydl-dispenser-db-222-bbbb"}
            )
        self.assertEqual(removed, ["gplaydl-dispenser-db-111-aaaa"])
        rm_calls = [c.args[0] for c in run.call_args_list if "rm" in c.args[0]]
        self.assertEqual(
            rm_calls, [["docker", "rm", "-f", "gplaydl-dispenser-db-111-aaaa"]]
        )
        ps_call = run.call_args_list[0].args[0]
        self.assertIn("name=gplaydl-dispenser-db-", ps_call)

    def test_verify_instance_identity_rejects_foreign_listener(self) -> None:
        process = mock.Mock(pid=4242)
        process.poll.return_value = None
        with mock.patch.object(local, "_listener_owner_pid", return_value=9999):
            with self.assertRaisesRegex(RuntimeError, "refusing to adopt"):
                local._verify_instance_identity(16002, process)
        with mock.patch.object(local, "_listener_owner_pid", return_value=4242):
            local._verify_instance_identity(16002, process)  # ours: no raise

    def test_start_allocates_dynamic_ports_and_unique_container_name(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            run_commands: list[list[str]] = []

            def fake_must_run(command, **kwargs):
                run_commands.append(command)
                return ""

            process = mock.Mock(pid=4242)
            process.poll.return_value = None
            popen = mock.Mock(return_value=process)
            with (
                mock.patch.object(local, "_reap_orphaned_dispensers") as reap,
                mock.patch.object(
                    local, "_run",
                    return_value=subprocess.CompletedProcess([], 0, "", ""),
                ),
                mock.patch.object(local, "_free_port", side_effect=[16001, 16002]),
                mock.patch.object(local, "_must_run", side_effect=fake_must_run),
                mock.patch.object(local, "_wait_postgres_final"),
                mock.patch.object(local, "_probe_postgres_port") as probe,
                mock.patch.object(local, "_wait_http"),
                mock.patch.object(local, "_verify_instance_identity") as verify,
                mock.patch.object(local.subprocess, "Popen", popen),
                mock.patch.object(
                    local, "_post_json",
                    side_effect=[{"apiKey": "key-123"}, {}],
                ),
            ):
                try:
                    api_key, base_url = local._start(root, "e@example.com", "aas_et/x")
                finally:
                    if local._log_handle is not None:
                        local._log_handle.close()
                        local._log_handle = None
                    # Do not leak mocked instance state into atexit.
                    local._postgres_name = None
                    local._dispenser_process = None

            reap.assert_called_once_with()
            self.assertEqual(api_key, "key-123")
            self.assertEqual(base_url, "http://127.0.0.1:16002")
            docker_run = run_commands[0]
            self.assertIn("127.0.0.1:16001:5432", docker_run)
            name = docker_run[docker_run.index("--name") + 1]
            self.assertTrue(name.startswith("gplaydl-dispenser-db-"))
            self.assertNotEqual(name, f"gplaydl-dispenser-db-{os.getpid()}")
            self.assertIn(local._instance_id, name)
            probe.assert_called_once_with(16001)
            server_env = popen.call_args.kwargs["env"]
            self.assertEqual(server_env["DISPENSER_ADDR"], "127.0.0.1:16002")
            self.assertIn("@127.0.0.1:16001/", server_env["DATABASE_URL"])
            verify.assert_called_once_with(16002, process)


if __name__ == "__main__":
    unittest.main()
