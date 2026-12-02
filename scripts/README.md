# Scripts

## Utility

- [`mirror_keepass_to_vaultwarden`](mirror_keepass_to_vaultwarden) — primary launcher for the Rust CLI.
- [`mirror_keepass_to_vaultwarden.py`](mirror_keepass_to_vaultwarden.py) — legacy compatibility workflow. Inputs use `config.json.age` or command-line options; `--encrypt-config` accepts JSON on stdin without a plaintext file. The config identity lives in macOS Keychain. Requires Python dependencies plus KeePassXC CLI and, for live import/export, Bitwarden CLI and age. Run `python scripts/mirror_keepass_to_vaultwarden.py --help` for options.
- [`web_frontend.py`](web_frontend.py) — run the optional loopback-only browser interface with `python scripts/web_frontend.py`, or with `docker compose up --build`. It invokes the Rust CLI, passes configuration to it over stdin, and keeps submitted values in memory without persisting run logs. It supports local dry runs, Bitwarden CLI imports, attachment/history uploads, and Vaultwarden-to-KeePass backups. See the root README for Compose mounts and the container-memory-only Bitwarden CLI setup.

## Tests

- [`tests/test_passkey_detection.py`](tests/test_passkey_detection.py) — synthetic encrypted KDBX passkey detection, safe warnings, dry-run counts, and refusal before network/staging on live import paths. Run with `PYTHONPATH=scripts python scripts/tests/test_passkey_detection.py`.
- [`tests/test_web_frontend.py`](tests/test_web_frontend.py) — request validation, Rust CLI stdin handoff, transient Bitwarden unlock, and safe summary filtering. Run with `PYTHONPATH=scripts python scripts/tests/test_web_frontend.py`.
- [`tests/test_vaultwarden_to_keepass_preserves_existing.py`](tests/test_vaultwarden_to_keepass_preserves_existing.py) — synthetic reverse-sync backup creation for empty and populated KDBX files; verifies existing files remain unchanged and imported entries land in separate backups. Run with `PYTHONPATH=scripts python scripts/tests/test_vaultwarden_to_keepass_preserves_existing.py`.
- [`tests/test_vaultwarden_roundtrip.py`](tests/test_vaultwarden_roundtrip.py) — isolated-server integration test that creates an encrypted KeePass database with a random password, syncs it through the real Bitwarden CLI, verifies the Vaultwarden item, and exports back to empty and populated KeePass destinations without overwriting either. Run inside Docker with an unlocked isolated CLI session and `VAULTWARDEN_TEST_URL` set to a local HTTPS endpoint.
- [`test_age_temp_encryption.py`](test_age_temp_encryption.py) — real age config/log/key encryption, cross-recipient decryption, ciphertext tampering, failed-write preservation, and mocked Keychain lifecycle (no real Keychain changes). Run with `python scripts/test_age_temp_encryption.py`.
- [`test_security_controls.py`](test_security_controls.py) — FIFO handoff safety, HTTPS checks, config permissions, server matching, and dry-run restrictions. Run with `PYTHONPATH=scripts python scripts/test_security_controls.py`.
- [`test_vaultwarden_export_cleanup.py`](test_vaultwarden_export_cleanup.py) — Vaultwarden JSON export cleanup in dry-run and backup flows. Run with `PYTHONPATH=scripts python scripts/test_vaultwarden_export_cleanup.py`.
- [`test_vaultwarden_keepass_groups.py`](test_vaultwarden_keepass_groups.py) — Vaultwarden folders/collections and attachment metadata in KeePass backups. Run with `PYTHONPATH=scripts python scripts/test_vaultwarden_keepass_groups.py`.
