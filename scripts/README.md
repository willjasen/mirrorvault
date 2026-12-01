# Scripts

## Utility

- [`mirror_keepass_to_vaultwarden.py`](mirror_keepass_to_vaultwarden.py) — inspect KeePass databases, stage encrypted validation exports, import through Bitwarden CLI, synchronize attachments/history, or back up Vaultwarden into KeePass. Inputs are configured with `config.json` or command-line options; requires Python dependencies plus KeePassXC CLI and, for live import/export, Bitwarden CLI, age, and OpenSSL. Run `python scripts/mirror_keepass_to_vaultwarden.py --help` for options.

## Tests

- [`tests/test_passkey_detection.py`](tests/test_passkey_detection.py) — synthetic encrypted KDBX passkey detection, 16-byte UUID/P-256 conversions in both directions, and safe refusal for 32-byte IDs, incomplete records, PRF entries, and backup-ineligible records. Run inside Docker with project dependencies installed.
- [`tests/test_vaultwarden_to_keepass_preserves_existing.py`](tests/test_vaultwarden_to_keepass_preserves_existing.py) — synthetic reverse-sync backup creation for empty and populated KDBX files; verifies existing files remain unchanged and imported entries land in separate backups. Run inside Docker with project dependencies installed.
- [`tests/test_vaultwarden_roundtrip.py`](tests/test_vaultwarden_roundtrip.py) — isolated-server test that imports an encrypted KeePass login and passkey through Bitwarden CLI, verifies the native credential and assertion signature, then backs up to empty and populated KeePass destinations without overwriting either. Run inside Docker with an unlocked disposable CLI session and local `VAULTWARDEN_TEST_URL`.
- [`test_age_temp_encryption.py`](test_age_temp_encryption.py) — encrypted temporary artifact creation, verification, and cleanup properties. Run inside Docker with age 1.3.2 or newer.
- [`test_security_controls.py`](test_security_controls.py) — FIFO handoff safety, HTTPS checks, config permissions, server matching, and dry-run restrictions. Run inside Docker with project dependencies installed.
- [`test_vaultwarden_export_cleanup.py`](test_vaultwarden_export_cleanup.py) — Vaultwarden JSON export cleanup in dry-run and backup flows. Run inside Docker with project dependencies installed.
- [`test_vaultwarden_keepass_groups.py`](test_vaultwarden_keepass_groups.py) — Vaultwarden folders/collections and attachment metadata in KeePass backups. Run inside Docker with project dependencies installed.
