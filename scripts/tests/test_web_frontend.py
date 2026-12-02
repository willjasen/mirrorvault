import http.client
import json
import subprocess
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

import web_frontend


class WebFrontendTests(unittest.TestCase):
    def test_build_request_keeps_secrets_out_of_command_arguments(self):
        config, command_args, master_password = web_frontend.build_request(
            {
                "mode": "keepass_to_vaultwarden",
                "operation": "import",
                "confirmed": True,
                "keepass_path": "/vault/private.kdbx",
                "keepass_password": "correct horse battery staple",
                "vaultwarden_url": "https://vault.example.com",
                "vaultwarden_organization_id": "org-id",
                "vaultwarden_master_password": "another secret",
            }
        )

        self.assertEqual(command_args, ["--config-file", "-", "--bw-cli"])
        self.assertNotIn("correct horse battery staple", command_args)
        self.assertEqual(
            config["keepass_databases"][0]["keepass_password"],
            "correct horse battery staple",
        )
        self.assertEqual(master_password, "another secret")
        self.assertNotIn("vaultwarden_master_password", config["global"])
        self.assertNotIn("another secret", command_args)

    def test_live_operation_requires_confirmation_and_attachment_target(self):
        with self.assertRaisesRegex(ValueError, "Confirm the live operation"):
            web_frontend.build_request(
                {
                    "mode": "keepass_to_vaultwarden",
                    "operation": "import",
                    "keepass_path": "/vault/private.kdbx",
                    "keepass_password": "password",
                    "vaultwarden_url": "https://vault.example.com",
                }
            )

        with self.assertRaisesRegex(ValueError, "organization ID"):
            web_frontend.build_request(
                {
                    "mode": "keepass_to_vaultwarden",
                    "operation": "attachments",
                    "confirmed": True,
                    "keepass_path": "/vault/private.kdbx",
                    "keepass_password": "password",
                    "vaultwarden_url": "https://vault.example.com",
                }
            )

    def test_vaultwarden_backup_config_uses_existing_cli_mode(self):
        config, command_args, master_password = web_frontend.build_request(
            {
                "mode": "vaultwarden_to_keepass",
                "operation": "backup",
                "confirmed": True,
                "keepass_password": "backup-password",
                "keepass_backup_path": "exports/custom.kdbx",
                "vaultwarden_url": "https://vault.example.com",
            }
        )

        self.assertEqual(command_args, ["--config-file", "-", "--vaultwarden-to-keepass"])
        self.assertEqual(config["global"]["mode"], "vaultwarden_to_keepass")
        self.assertEqual(master_password, "")
        self.assertEqual(
            config["keepass_databases"][0]["keepass_backup_path"],
            "exports/custom.kdbx",
        )

    def test_public_summary_excludes_item_and_database_names(self):
        output = json.dumps(
            {
                "databases": [
                    {
                        "database": "private-file-name",
                        "summary": {
                            "count": 3,
                            "with_attachments": 1,
                            "groups": ["private group"],
                        },
                    }
                ]
            }
        )

        summary = web_frontend.extract_public_summary(output)

        self.assertEqual(
            summary,
            [
                {
                    "database": "Database 1",
                    "counts": {"Items": 3, "Items with attachments": 1},
                }
            ],
        )
        self.assertNotIn("private-file-name", json.dumps(summary))
        self.assertNotIn("private group", json.dumps(summary))

    def test_run_manager_invokes_rust_cli_with_configuration_on_stdin(self):
        config = {
            "global": {"mode": "keepass_to_vaultwarden"},
            "keepass_databases": [{"keepass_password": "private-password"}],
        }
        expected_input = json.dumps(config)
        result = subprocess.CompletedProcess(
            args=[],
            returncode=0,
            stdout=json.dumps(
                {
                    "databases": [
                        {
                            "database": "private-file-name",
                            "summary": {"count": 3, "with_attachments": 1},
                        }
                    ]
                }
            ),
            stderr="",
        )
        manager = web_frontend.RunManager()
        manager._job = {"job_id": "job", "status": "running"}

        with patch.object(web_frontend, "CLI_PATH", Path("/usr/local/bin/mirrorvault")):
            with patch.object(web_frontend.subprocess, "run", return_value=result) as run:
                manager._run("job", config, ["--config-file", "-", "--dry-run"])

        self.assertEqual(
            run.call_args.args[0],
            ["/usr/local/bin/mirrorvault", "--config-file", "-", "--dry-run"],
        )
        self.assertEqual(run.call_args.kwargs["input"], expected_input)
        self.assertEqual(
            manager.status("job")["summary"],
            [
                {
                    "database": "Database 1",
                    "counts": {"Items": 3, "Items with attachments": 1},
                }
            ],
        )
        self.assertNotIn("private-file-name", json.dumps(manager.status("job")))

    def test_live_runs_use_ephemeral_encrypted_key_storage_and_clean_it_up(self):
        for returncode in (0, 1):
            with self.subTest(returncode=returncode):
                config = {"global": {"mode": "keepass_to_vaultwarden"}, "keepass_databases": []}
                manager = web_frontend.RunManager()
                manager._job = {"job_id": "job", "status": "running"}
                captured = {}
                def fake_cli(command, **kwargs):
                    submitted = json.loads(kwargs["input"])
                    key_dir = Path(submitted["global"]["key_dir"])
                    self.assertTrue(key_dir.is_dir())
                    captured["key_dir"] = key_dir
                    captured["env"] = kwargs["env"].copy()
                    self.assertNotIn("synthetic-storage-identity", command)
                    return subprocess.CompletedProcess(command, returncode, '{"databases":[]}', "")
                with patch.dict(web_frontend.os.environ, {"BW_SESSION": "synthetic-session"}, clear=True), \
                        patch.object(web_frontend, "generate_storage_identity", return_value="synthetic-storage-identity"), \
                        patch.object(web_frontend.subprocess, "run", side_effect=fake_cli):
                    manager._run("job", config, ["--config-file", "-", "--bw-cli"])
                self.assertEqual(captured["env"]["MIRRORVAULT_CONFIG_IDENTITY"], "synthetic-storage-identity")
                self.assertFalse(captured["key_dir"].exists())
                self.assertEqual(manager.status("job")["status"], "completed" if returncode == 0 else "failed")
                self.assertNotIn("synthetic-storage-identity", json.dumps(manager.status("job")))

    def test_storage_identity_failure_stops_before_cli(self):
        manager = web_frontend.RunManager()
        manager._job = {"job_id": "job", "status": "running"}
        config = {"global": {}, "keepass_databases": []}
        with patch.dict(web_frontend.os.environ, {"BW_SESSION": "synthetic-session"}, clear=True), \
                patch.object(web_frontend, "generate_storage_identity", side_effect=web_frontend.EncryptedStorageError("age-keygen unavailable")), \
                patch.object(web_frontend.subprocess, "run") as run:
            manager._run("job", config, ["--config-file", "-", "--bw-cli"])
        run.assert_not_called()
        self.assertEqual(manager.status("job")["status"], "failed")
        self.assertIn("age-keygen", manager.status("job")["message"])

    def test_master_password_unlocks_bw_without_argv_or_persisted_session(self):
        unlock = subprocess.CompletedProcess(
            args=[],
            returncode=0,
            stdout="session-key",
            stderr="",
        )
        captured: dict[str, object] = {}

        def fake_unlock(*args, **kwargs):
            captured["command"] = args[0]
            captured["env"] = kwargs["env"].copy()
            return unlock

        with patch.dict(
            web_frontend.os.environ,
            {"BW_SESSION": "", "MIRRORVAULT_BW_CLI": "bw"},
            clear=False,
        ):
            with patch.object(
                web_frontend.subprocess, "run", side_effect=fake_unlock
            ) as run:
                child_env = web_frontend.prepare_child_environment(
                    ["--config-file", "-", "--bw-cli"],
                    "vaultwarden-master-password",
                )

        self.assertEqual(
            captured["command"],
            ["bw", "unlock", "--passwordenv", "MIRRORVAULT_WEB_MASTER_PASSWORD", "--raw"],
        )
        self.assertNotIn("vaultwarden-master-password", captured["command"])
        self.assertEqual(
            captured["env"]["MIRRORVAULT_WEB_MASTER_PASSWORD"],
            "vaultwarden-master-password",
        )
        self.assertEqual(child_env["BW_SESSION"], "session-key")
        self.assertNotIn("MIRRORVAULT_WEB_MASTER_PASSWORD", child_env)
        self.assertNotEqual(web_frontend.os.environ.get("BW_SESSION"), "session-key")

    def test_dry_run_does_not_unlock_bitwarden_cli(self):
        with patch.object(web_frontend.subprocess, "run") as run:
            web_frontend.prepare_child_environment(
                ["--config-file", "-", "--dry-run"],
                "vaultwarden-master-password",
            )
        run.assert_not_called()

    def test_server_rejects_unexpected_host_and_cross_origin_posts(self):
        server = web_frontend.FrontendServer("127.0.0.1", 0)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=3)
            connection.request("GET", "/", headers={"Host": f"attacker.example:{server.server_port}"})
            response = connection.getresponse()
            self.assertEqual(response.status, 403)
            response.read()

            connection.request(
                "POST",
                "/api/run",
                body="{}",
                headers={
                    "Host": f"127.0.0.1:{server.server_port}",
                    "Origin": "http://attacker.example",
                    "Content-Type": "application/json",
                    "Content-Length": "2",
                    "X-Request-Token": server.request_token,
                },
            )
            response = connection.getresponse()
            self.assertEqual(response.status, 403)
            response.read()
            connection.close()
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=3)


if __name__ == "__main__":
    unittest.main()
